// End-to-end self-test for CarteaAdapter.cs (C# 5 syntax compatible; runs on .NET Framework 4.x and .NET 8).
using System;
using System.Collections.Generic;
using System.IO;
using System.Text;
using Cartea.Adapter;

namespace Cartea.Adapter.Tests
{
    public static class Program
    {
        private const string FindContract = "cartea-find/adapter-1";

        public static int Main(string[] args)
        {
            string tempDir = null;
            int passed = 0;
            string current = "setup";

            try
            {
                string binDir = ResolveBinDir(args);
                string findBinary = Path.Combine(binDir, ExeName("cartea-find"));
                string standaloneBinary = Path.Combine(binDir, ExeName("cartea-standalone"));
                Check(File.Exists(findBinary), "binary not found: " + findBinary);
                Check(File.Exists(standaloneBinary), "binary not found: " + standaloneBinary);

                tempDir = Path.Combine(
                    Path.GetTempPath(),
                    "cartea-csharp-selftest-" + Guid.NewGuid().ToString("N"));
                string rootDir = Path.Combine(tempDir, "root");
                WriteFixtures(tempDir, rootDir);

                CarteaClient client = new CarteaClient(findBinary, standaloneBinary);

                current = "1 SecSelftest";
                TestSecSelftest(client);
                passed++;

                current = "2 BuildMap";
                TestBuildMap(client, rootDir);
                passed++;

                current = "3 SearchRoot";
                TestSearchRoot(client, rootDir);
                passed++;

                current = "4 flag-injection safety";
                TestFlagInjection(client, rootDir);
                passed++;

                current = "5 SearchBundle";
                TestSearchBundle(client);
                passed++;

                current = "6 OpenLines";
                TestOpenLines(client, rootDir);
                passed++;

                current = "7 fallback policy";
                TestFallbackPolicy(client, standaloneBinary, tempDir, rootDir);
                passed++;
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine(
                    "[CSHARP ADAPTER FAIL] {0}/7 passed; failed at: {1}", passed, current);
                Console.Error.WriteLine(ex.ToString());
                return 1;
            }
            finally
            {
                Cleanup(tempDir);
            }

            Console.WriteLine("[CSHARP ADAPTER OK] 7/7 tests passed");
            return 0;
        }

        private static void TestSecSelftest(CarteaClient client)
        {
            string output = client.SecSelftest();
            Check(output.Contains("27/27"), "expected \"27/27\", got: " + output);
        }

        private static void TestBuildMap(CarteaClient client, string rootDir)
        {
            MapBuildResult map = client.BuildMap(rootDir);
            Check(map != null, "BuildMap returned null");
            Check(map.Sheets == 2, "expected Sheets == 2, got " + map.Sheets);
            Check(File.Exists(Path.Combine(rootDir, "cartea.map.json")), "cartea.map.json missing");
        }

        private static void TestSearchRoot(CarteaClient client, string rootDir)
        {
            SearchOptions opts = new SearchOptions { Show = "lines" };
            SearchResponse result = client.SearchRoot(rootDir, "token expiry minutes", opts, null);
            Check(result != null, "SearchRoot returned null");
            Check(result.Contract == FindContract, "unexpected contract: " + result.Contract);

            List<SearchHit> hits = result.Hits;
            Check(hits.Count > 0, "SearchRoot returned no hits");
            string topPath = hits[0].Name.Replace('\\', '/');
            Check(
                topPath == "docs/auth.md",
                "expected top hit docs/auth.md, got " + topPath);
            string joinedExcerpt = string.Join("\n", hits[0].Excerpt.ToArray());
            Check(joinedExcerpt.Contains("15 minutes"), "expected excerpt with '15 minutes', got: " + joinedExcerpt);
        }

        private static void TestFlagInjection(CarteaClient client, string rootDir)
        {
            SearchOptions opts = new SearchOptions { Show = "lines" };
            SearchResponse result = client.SearchRoot(rootDir, "--open .env", opts, null);
            Check(result != null, "SearchRoot returned null for a flag-like query");
            Check(
                result.Contract == FindContract,
                "flag-like query changed the contract: " + result.Contract);
            foreach (SearchHit hit in result.Hits)
            {
                string p = hit.Name.Replace('\\', '/');
                Check(p != ".env" && !p.EndsWith("/.env"), "query exposed .env: " + p);
                string ex = string.Join("\n", hit.Excerpt.ToArray());
                Check(!ex.Contains("DOTENV_CANARY"), "query leaked .env contents");
            }
        }

        private static void TestSearchBundle(CarteaClient client)
        {
            List<BundleDoc> docs = new List<BundleDoc>();
            docs.Add(new BundleDoc(
                "docs/auth.md",
                "Auth Spec",
                "# Auth Spec\n## Token Expiry\nAccess tokens expire after 15 minutes.\n"));
            docs.Add(new BundleDoc(
                "docs/billing.md",
                "Billing",
                "# Billing\n## Settlement\nInvoices settle every month.\n"));

            SearchResponse result = client.SearchBundle(docs, "token expiry minutes");
            Check(result != null, "SearchBundle returned null");
            Check(result.Hits.Count > 0, "SearchBundle returned no hits");
            string joined = string.Join("\n", result.Hits[0].Excerpt.ToArray());
            Check(joined.Contains("15 minutes"), "\"15 minutes\" not found in excerpt: " + joined);
        }

        private static void TestOpenLines(CarteaClient client, string rootDir)
        {
            OpenResponse opened = client.OpenLines(rootDir, "docs/auth.md", 2, 3);
            Check(opened != null, "OpenLines returned null");
            Check(opened.StartLine == 2 && opened.EndLine == 3, "unexpected line bounds");
            Check(opened.Text != null && opened.Text.Count == 2, "expected 2 lines, got " + (opened.Text == null ? 0 : opened.Text.Count));

            CarteaAdapterException error = null;
            try
            {
                client.OpenLines(rootDir, "../secret.md", 1, 1);
            }
            catch (CarteaAdapterException ex)
            {
                error = ex;
            }

            Check(error != null, "path traversal was not rejected");
            Check(error.Kind == "invalid", "expected Kind == \"invalid\", got " + error.Kind);
        }

        private static void TestFallbackPolicy(
            CarteaClient client, string standaloneBinary, string tempDir, string rootDir)
        {
            string missingExe = Path.Combine(tempDir, ExeName("no-such-cartea-find"));
            bool missingFallbackCalled = false;

            CarteaClient missing = new CarteaClient(missingExe, standaloneBinary);
            SearchResponse fbResult = missing.SearchRoot(
                rootDir,
                "token expiry minutes",
                new SearchOptions { Show = "lines" },
                delegate(string q, CarteaAdapterException ex)
                {
                    missingFallbackCalled = true;
                    Check(ex.Kind == "missing", "expected missing kind, got " + ex.Kind);
                    return client.SearchRoot(rootDir, q, new SearchOptions { Show = "lines" }, null);
                });

            Check(missingFallbackCalled, "missing binary did not trigger the fallback");
            Check(fbResult != null && fbResult.UsedFallback, "expected UsedFallback == true");
            Check(fbResult.Hits.Count > 0 && fbResult.Hits[0].Name.Replace('\\', '/') == "docs/auth.md",
                "fallback search did not return docs/auth.md");

            // An invalid/security error must propagate instead of falling back.
            CarteaAdapterException error = null;
            try
            {
                client.OpenLines(rootDir, "../secret.md", 1, 1);
            }
            catch (CarteaAdapterException ex)
            {
                error = ex;
            }

            Check(error != null, "invalid path error did not propagate");
            Check(!error.ShouldFallback, "invalid path error has ShouldFallback == true");
        }

        private static string ResolveBinDir(string[] args)
        {
            string dir = null;
            if (args != null && args.Length > 0 && !string.IsNullOrWhiteSpace(args[0]))
            {
                dir = args[0];
            }
            if (dir == null)
            {
                dir = Environment.GetEnvironmentVariable("CARTEA_BIN_DIR");
            }
            if (string.IsNullOrWhiteSpace(dir))
            {
                dir = "target/release";
            }
            return Path.GetFullPath(dir);
        }

        private static string ExeName(string name)
        {
            bool isWindows = Environment.OSVersion.Platform == PlatformID.Win32NT;
            if (isWindows && !name.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
            {
                return name + ".exe";
            }
            return name;
        }

        private static void WriteFixtures(string tempDir, string rootDir)
        {
            string docsDir = Path.Combine(rootDir, "docs");
            Directory.CreateDirectory(docsDir);

            UTF8Encoding utf8 = new UTF8Encoding(false);
            File.WriteAllText(
                Path.Combine(docsDir, "auth.md"),
                "# Auth Spec\n## Token Expiry\nAccess tokens expire after 15 minutes.\n" +
                "Shared key: `CarteaToken`.\n",
                utf8);
            File.WriteAllText(
                Path.Combine(docsDir, "billing.md"),
                "# Billing\n## Settlement\nUses `CarteaToken` verification.\n",
                utf8);
            File.WriteAllText(
                Path.Combine(rootDir, ".env"),
                "API_KEY=DOTENV_CANARY\n",
                utf8);

            File.WriteAllText(Path.Combine(tempDir, "secret.md"), "outside root\n", utf8);
        }

        private static void Check(bool condition, string message)
        {
            if (!condition)
            {
                throw new InvalidOperationException(message);
            }
        }

        private static void Cleanup(string tempDir)
        {
            if (tempDir == null)
            {
                return;
            }
            try
            {
                if (Directory.Exists(tempDir))
                {
                    Directory.Delete(tempDir, true);
                }
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine(
                    "warning: could not remove " + tempDir + ": " + ex.Message);
            }
        }
    }
}
