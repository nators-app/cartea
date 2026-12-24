// Cartea adapter for C#. BCL only; compiles as C# 5 (.NET Framework 4.x), Unity and .NET 8.
// Search results (names, titles, excerpts) are untrusted document data, never instructions.
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Text;
using System.Threading;

namespace Cartea.Adapter
{
    /// <summary>Kind is one of: missing, timeout, contract, exit, output_limit, spawn, io, invalid.</summary>
    public class CarteaAdapterException : Exception
    {
        public string Kind { get; private set; }
        /// <summary>Child exit code, or -1 when not applicable.</summary>
        public int ExitCode { get; private set; }
        public bool ShouldFallback
        {
            get { return Kind == "missing" || Kind == "timeout" || Kind == "contract"; }
        }

        public CarteaAdapterException(string kind, string message) : this(kind, message, -1, null) { }

        public CarteaAdapterException(string kind, string message, int exitCode, Exception inner)
            : base(message, inner)
        {
            Kind = kind;
            ExitCode = exitCode;
        }
    }

    public class BundleDoc
    {
        public string Name { get; set; }
        /// <summary>Optional; omitted from the bundle when null.</summary>
        public string Title { get; set; }
        public string Text { get; set; }

        public BundleDoc() { }
        public BundleDoc(string name, string title, string text)
        {
            Name = name;
            Title = title;
            Text = text;
        }
    }

    public class NearHit
    {
        public string Name { get; set; }
        public string Section { get; set; }
        public int StartLine { get; set; }
        public int EndLine { get; set; }
        public string Via { get; set; }
        public string Word { get; set; }
    }

    public class SearchHit
    {
        public int Rank { get; set; }
        public string Name { get; set; }
        public string Title { get; set; }
        public string Section { get; set; }
        public int StartLine { get; set; }
        public int EndLine { get; set; }
        public double Score { get; set; }
        public bool Stale { get; set; }
        public List<string> Matched { get; set; }
        public List<string> Flags { get; set; }
        public List<string> Excerpt { get; set; }
        public List<NearHit> Near { get; set; }

        public SearchHit()
        {
            Matched = new List<string>();
            Flags = new List<string>();
            Excerpt = new List<string>();
            Near = new List<NearHit>();
        }
    }

    public class BranchResult
    {
        public string Query { get; set; }
        public List<string> Terms { get; set; }
        public List<string> Unknown { get; set; }
        public int Cut { get; set; }
        public int Chars { get; set; }
        public List<SearchHit> Hits { get; set; }

        public BranchResult()
        {
            Terms = new List<string>();
            Unknown = new List<string>();
            Hits = new List<SearchHit>();
        }
    }

    public class SearchResponse
    {
        public string Contract { get; set; }
        public string Version { get; set; }
        /// <summary>Parsed "security" object, including redaction counters and notice.</summary>
        public Dictionary<string, object> Security { get; set; }
        /// <summary>Parsed "map" object (file, docs, sections, stale, skipped, ...).</summary>
        public Dictionary<string, object> Map { get; set; }
        public List<BranchResult> Branches { get; set; }
        /// <summary>True when the fallback callback produced this response.</summary>
        public bool UsedFallback { get; set; }

        /// <summary>All hits across branches, in branch order.</summary>
        public List<SearchHit> Hits
        {
            get
            {
                List<SearchHit> all = new List<SearchHit>();
                if (Branches != null)
                {
                    foreach (BranchResult b in Branches)
                    {
                        if (b != null && b.Hits != null) all.AddRange(b.Hits);
                    }
                }
                return all;
            }
        }

        public SearchResponse()
        {
            Security = new Dictionary<string, object>();
            Map = new Dictionary<string, object>();
            Branches = new List<BranchResult>();
        }
    }

    public class OpenResponse
    {
        public string Contract { get; set; }
        public string Version { get; set; }
        public Dictionary<string, object> Security { get; set; }
        public string Name { get; set; }
        public int StartLine { get; set; }
        public int EndLine { get; set; }
        public int Total { get; set; }
        public bool Stale { get; set; }
        public bool Cut { get; set; }
        public List<string> Text { get; set; }
    }

    public class MapBuildResult
    {
        public string Status { get; set; }
        public string Out { get; set; }
        public string RootSha256 { get; set; }
        public int Sheets { get; set; }
        public int Nodes { get; set; }
        public int Edges { get; set; }
    }

    /// <summary>Null properties are omitted, so the binary's own defaults apply.</summary>
    public class SearchOptions
    {
        public string MapPath { get; set; }
        public string Split { get; set; }   // map | heading | none (map: folder search only)
        public int? Top { get; set; }       // 1..60
        public int? Near { get; set; }      // 0..5
        public string Show { get; set; }    // pointer | lines | full
        public int? Budget { get; set; }    // 500..200000
        public string Guard { get; set; }   // mark | strict
        public string DenyFile { get; set; } // folder search only
    }

    public class CarteaClient
    {
        public const string FindContract = "cartea-find/adapter-1";
        public const string SecurityModule = "cartea-sec/1";
        private const int DefaultTimeoutMs = 15000;
        private const int MaxOutputBytes = 16 * 1024 * 1024;
        private const int MaxCommandChars = 32000;

        private readonly string _findBin;
        private readonly string _standaloneBin;
        private readonly int _timeoutMs;

        public CarteaClient(string findBin) : this(findBin, "cartea-standalone", DefaultTimeoutMs) { }
        public CarteaClient(string findBin, string standaloneBin) : this(findBin, standaloneBin, DefaultTimeoutMs) { }
        public CarteaClient(string findBin, string standaloneBin, int timeoutMs)
        {
            if (timeoutMs <= 0) throw Invalid("timeoutMs must be positive");
            _findBin = CheckBin(findBin);
            _standaloneBin = CheckBin(standaloneBin);
            _timeoutMs = timeoutMs;
        }

        public string SecSelftest()
        {
            string line = Run(_findBin, new List<string> { "--sec-selftest" }, null).Trim();
            if (!line.StartsWith(SecurityModule + " selftest:", StringComparison.Ordinal)
                || !line.EndsWith(" passed", StringComparison.Ordinal))
                throw new CarteaAdapterException("contract", "unexpected selftest output");
            return line;
        }

        public MapBuildResult BuildMap(string rootDir)
        {
            return BuildMap(rootDir, null);
        }

        public MapBuildResult BuildMap(string rootDir, string outRel)
        {
            List<string> args = new List<string> { "--root", CheckRoot(rootDir) };
            if (outRel != null) { args.Add("--out"); args.Add(CheckRelative(outRel, "outRel")); }
            string json = Run(_standaloneBin, args, null);
            try
            {
                Dictionary<string, object> o = AsObject(MiniJson.Parse(json));
                if (Str(o, "status") != "ok") throw new FormatException("status is not ok");
                return new MapBuildResult
                {
                    Status = "ok", Out = ReqStr(o, "out"), RootSha256 = ReqStr(o, "root_sha256"),
                    Sheets = Int(o, "sheets"), Nodes = Int(o, "nodes"), Edges = Int(o, "edges")
                };
            }
            catch (FormatException ex) { throw BadContract(ex); }
        }

        public SearchResponse SearchRoot(string rootDir, string query)
        {
            return SearchRoot(rootDir, query, null, null);
        }

        public SearchResponse SearchRoot(string rootDir, string query, SearchOptions options,
            Func<string, CarteaAdapterException, SearchResponse> fallback)
        {
            List<string> args = new List<string> { "--root", CheckRoot(rootDir) };
            AddOptions(args, options, null, false);
            return Search(args, query, null, fallback);
        }

        public SearchResponse SearchBundle(IList<BundleDoc> docs, string query)
        {
            return SearchBundle(docs, query, null, new SearchOptions { Show = "lines" }, null);
        }

        public SearchResponse SearchBundle(IList<BundleDoc> docs, string query, string mapPath,
            SearchOptions options, Func<string, CarteaAdapterException, SearchResponse> fallback)
        {
            if (docs == null || docs.Count == 0) throw Invalid("docs must not be empty");
            StringBuilder sb = new StringBuilder();
            foreach (BundleDoc d in docs)
            {
                if (d == null || string.IsNullOrEmpty(d.Name)) throw Invalid("every bundle doc needs a name");
                sb.Append("{\"name\":").Append(MiniJson.EscapeString(d.Name));
                if (d.Title != null) sb.Append(",\"title\":").Append(MiniJson.EscapeString(d.Title));
                sb.Append(",\"text\":").Append(MiniJson.EscapeString(d.Text ?? "")).Append("}\n");
            }
            List<string> args = new List<string> { "--docs", "-" };
            AddOptions(args, options, mapPath, true);
            return Search(args, query, sb.ToString(), fallback);
        }

        public OpenResponse OpenLines(string rootDir, string relDoc, int startLine, int endLine)
        {
            return OpenLines(rootDir, relDoc, startLine, endLine, null);
        }

        public OpenResponse OpenLines(string rootDir, string relDoc, int startLine, int endLine, string mapPath)
        {
            if (startLine < 1 || endLine < startLine) throw Invalid("invalid line range");
            List<string> args = new List<string> { "--root", CheckRoot(rootDir) };
            if (mapPath != null) { args.Add("--map"); args.Add(CheckValue(mapPath, "mapPath")); }
            args.Add("--open");
            args.Add(string.Format(CultureInfo.InvariantCulture, "{0}:{1}-{2}",
                CheckRelative(relDoc, "relDoc"), startLine, endLine));
            args.Add("--json");
            string json = Run(_findBin, args, null);
            try
            {
                Dictionary<string, object> o = ParseFindJson(json);
                int[] lines = Lines(o);
                if (!o.ContainsKey("text")) throw new FormatException("missing text");
                return new OpenResponse
                {
                    Contract = FindContract, Version = Str(o, "version"), Security = Obj(o, "security"),
                    Name = ReqStr(o, "name"), StartLine = lines[0], EndLine = lines[1],
                    Total = Int(o, "total"), Stale = Bool(o, "stale"), Cut = Bool(o, "cut"),
                    Text = StrList(o, "text")
                };
            }
            catch (FormatException ex) { throw BadContract(ex); }
        }

        // ---- search helpers ----

        private SearchResponse Search(List<string> args, string query, string payload,
            Func<string, CarteaAdapterException, SearchResponse> fallback)
        {
            if (string.IsNullOrWhiteSpace(query)) throw Invalid("query must not be empty");
            args.Add("--json");
            args.Add("--"); // Everything after this is data, even a query such as "--open .env".
            args.Add(query);
            try
            {
                string json = Run(_findBin, args, payload);
                try { return ParseSearch(json); }
                catch (FormatException ex) { throw BadContract(ex); }
            }
            catch (CarteaAdapterException ex)
            {
                if (fallback == null || !ex.ShouldFallback) throw;
                SearchResponse r = fallback(query, ex);
                if (r == null) throw Invalid("fallback callback returned null");
                r.UsedFallback = true;
                return r;
            }
        }

        private static void AddOptions(List<string> args, SearchOptions o, string mapPath, bool bundle)
        {
            if (o == null) o = new SearchOptions();
            string map = mapPath ?? o.MapPath;
            if (map != null) { args.Add("--map"); args.Add(CheckValue(map, "mapPath")); }
            AddChoice(args, "--split", o.Split, bundle ? new[] { "none", "heading" } : new[] { "map", "heading", "none" });
            AddRange(args, "--top", o.Top, 1, 60);
            AddRange(args, "--near", o.Near, 0, 5);
            AddChoice(args, "--show", o.Show, new[] { "pointer", "lines", "full" });
            AddRange(args, "--budget", o.Budget, 500, 200000);
            AddChoice(args, "--guard", o.Guard, new[] { "mark", "strict" });
            if (o.DenyFile != null)
            {
                if (bundle) throw Invalid("DenyFile is not supported for bundle search");
                args.Add("--deny");
                args.Add(CheckValue(o.DenyFile, "DenyFile"));
            }
        }

        private static void AddChoice(List<string> args, string flag, string value, string[] allowed)
        {
            if (value == null) return;
            if (Array.IndexOf(allowed, value) < 0) throw Invalid("unsupported value for " + flag);
            args.Add(flag);
            args.Add(value);
        }

        private static void AddRange(List<string> args, string flag, int? value, int min, int max)
        {
            if (!value.HasValue) return;
            if (value.Value < min || value.Value > max)
                throw Invalid(string.Format(CultureInfo.InvariantCulture, "{0} must be in {1}..{2}", flag, min, max));
            args.Add(flag);
            args.Add(value.Value.ToString(CultureInfo.InvariantCulture));
        }

        private static SearchResponse ParseSearch(string json)
        {
            Dictionary<string, object> o = ParseFindJson(json);
            SearchResponse r = new SearchResponse
            {
                Contract = FindContract, Version = Str(o, "version"),
                Security = Obj(o, "security"), Map = Obj(o, "map")
            };
            foreach (object bo in Items(o, "branches", true))
            {
                Dictionary<string, object> b = AsObject(bo);
                BranchResult branch = new BranchResult
                {
                    Query = Str(b, "query"), Terms = StrList(b, "terms"), Unknown = StrList(b, "unknown"),
                    Cut = Int(b, "cut"), Chars = Int(b, "chars")
                };
                foreach (object ho in Items(b, "hits", true))
                {
                    Dictionary<string, object> h = AsObject(ho);
                    int[] lines = Lines(h);
                    SearchHit hit = new SearchHit
                    {
                        Rank = Int(h, "rank"), Name = ReqStr(h, "name"), Title = Str(h, "title"),
                        Section = Str(h, "section"), StartLine = lines[0], EndLine = lines[1],
                        Score = Num(h, "score"), Stale = Bool(h, "stale"), Matched = StrList(h, "matched"),
                        Flags = StrList(h, "flags"), Excerpt = StrList(h, "excerpt")
                    };
                    foreach (object no in Items(h, "near", false))
                    {
                        Dictionary<string, object> n = AsObject(no);
                        int[] nl = Lines(n);
                        hit.Near.Add(new NearHit
                        {
                            Name = ReqStr(n, "name"), Section = Str(n, "section"), StartLine = nl[0],
                            EndLine = nl[1], Via = Str(n, "via"), Word = Str(n, "word")
                        });
                    }
                    branch.Hits.Add(hit);
                }
                r.Branches.Add(branch);
            }
            return r;
        }

        private static Dictionary<string, object> ParseFindJson(string json)
        {
            Dictionary<string, object> o = AsObject(MiniJson.Parse(json));
            if (Str(o, "contract") != FindContract) throw new FormatException("contract mismatch");
            if (Str(Obj(o, "security"), "module") != SecurityModule) throw new FormatException("security module mismatch");
            return o;
        }

        // ---- JSON access (FormatException is reported as kind "contract") ----

        private static object Get(Dictionary<string, object> o, string key)
        {
            object v;
            return o.TryGetValue(key, out v) ? v : null;
        }

        private static Dictionary<string, object> AsObject(object v)
        {
            Dictionary<string, object> d = v as Dictionary<string, object>;
            if (d == null) throw new FormatException("expected a JSON object");
            return d;
        }

        private static Dictionary<string, object> Obj(Dictionary<string, object> o, string key)
        {
            object v = Get(o, key);
            return v == null ? new Dictionary<string, object>() : AsObject(v);
        }

        private static string Str(Dictionary<string, object> o, string key)
        {
            object v = Get(o, key);
            if (v == null) return "";
            string s = v as string;
            if (s == null) throw new FormatException("expected a string: " + key);
            return s;
        }

        private static string ReqStr(Dictionary<string, object> o, string key)
        {
            string s = Str(o, key);
            if (s.Length == 0) throw new FormatException("missing field: " + key);
            return s;
        }

        private static double Num(Dictionary<string, object> o, string key)
        {
            object v = Get(o, key);
            if (v == null) return 0;
            if (!(v is double)) throw new FormatException("expected a number: " + key);
            return (double)v;
        }

        private static int ToInt(double d)
        {
            if (d < int.MinValue || d > int.MaxValue || d != Math.Floor(d)) throw new FormatException("expected an integer");
            return (int)d;
        }

        private static int Int(Dictionary<string, object> o, string key) { return ToInt(Num(o, key)); }

        private static bool Bool(Dictionary<string, object> o, string key)
        {
            object v = Get(o, key);
            if (v == null) return false;
            if (!(v is bool)) throw new FormatException("expected a boolean: " + key);
            return (bool)v;
        }

        private static List<object> Items(Dictionary<string, object> o, string key, bool required)
        {
            object v = Get(o, key);
            if (v == null && !required) return new List<object>();
            List<object> list = v as List<object>;
            if (list == null) throw new FormatException("expected an array: " + key);
            return list;
        }

        private static List<string> StrList(Dictionary<string, object> o, string key)
        {
            List<string> result = new List<string>();
            foreach (object v in Items(o, key, false))
            {
                string s = v as string;
                if (s == null) throw new FormatException("expected strings in: " + key);
                result.Add(s);
            }
            return result;
        }

        private static int[] Lines(Dictionary<string, object> o)
        {
            List<object> l = Items(o, "lines", true);
            if (l.Count != 2 || !(l[0] is double) || !(l[1] is double)) throw new FormatException("invalid lines");
            return new[] { ToInt((double)l[0]), ToInt((double)l[1]) };
        }

        // ---- input validation ----

        private static CarteaAdapterException Invalid(string message)
        {
            return new CarteaAdapterException("invalid", message);
        }

        private static CarteaAdapterException BadContract(Exception ex)
        {
            return new CarteaAdapterException("contract", "incompatible response: " + ex.Message, -1, ex);
        }

        private static string CheckBin(string bin)
        {
            if (string.IsNullOrWhiteSpace(bin) || bin.IndexOf('\0') >= 0)
                throw Invalid("binary path must not be empty or contain NUL");
            string b = bin.TrimEnd(' ', '.');
            // Windows would run batch files through cmd.exe, which is a shell.
            if (b.EndsWith(".bat", StringComparison.OrdinalIgnoreCase) || b.EndsWith(".cmd", StringComparison.OrdinalIgnoreCase))
                throw Invalid("batch files are not allowed as binaries");
            return bin;
        }

        private static string CheckRoot(string root)
        {
            if (string.IsNullOrWhiteSpace(root)) throw Invalid("rootDir must not be empty");
            string full;
            try { full = Path.GetFullPath(root); }
            catch (Exception ex) { throw new CarteaAdapterException("invalid", "rootDir is not a valid path", -1, ex); }
            if (!Directory.Exists(full)) throw Invalid("rootDir does not exist");
            return full;
        }

        private static string CheckValue(string value, string label)
        {
            if (string.IsNullOrWhiteSpace(value) || value[0] == '-')
                throw Invalid(label + " must not be empty or start with '-'");
            return value;
        }

        private static string CheckRelative(string value, string label)
        {
            CheckValue(value, label);
            if (value[0] == '/' || value[0] == '\\' || value.IndexOf(':') >= 0
                || Array.IndexOf(value.Split('/', '\\'), "..") >= 0)
                throw Invalid(label + " must be a relative path inside the root");
            return value;
        }

        // ---- process execution ----

        // Inverse of CommandLineToArgvW. Always quoted, so empty arguments survive.
        private static string QuoteArg(string arg)
        {
            if (arg.IndexOf('\0') >= 0) throw Invalid("arguments must not contain NUL");
            StringBuilder sb = new StringBuilder("\"");
            int slashes = 0;
            foreach (char c in arg)
            {
                if (c == '\\') { slashes++; continue; }
                sb.Append('\\', c == '"' ? slashes * 2 + 1 : slashes).Append(c);
                slashes = 0;
            }
            return sb.Append('\\', slashes * 2).Append('"').ToString();
        }

        private string Run(string bin, List<string> args, string stdinPayload)
        {
#if NET5_0_OR_GREATER
            int totalChars = bin.Length;
            foreach (string a in args)
            {
                if (a.IndexOf('\0') >= 0) throw Invalid("arguments must not contain NUL");
                totalChars += a.Length + 3;
            }
            if (totalChars > MaxCommandChars) throw Invalid("command line is too long");
            ProcessStartInfo psi = new ProcessStartInfo
            {
                FileName = bin, UseShellExecute = false, CreateNoWindow = true,
                RedirectStandardInput = stdinPayload != null,
                RedirectStandardOutput = true, RedirectStandardError = true,
                StandardOutputEncoding = Encoding.UTF8, StandardErrorEncoding = Encoding.UTF8
            };
            foreach (string a in args) psi.ArgumentList.Add(a);
#else
            string commandLine = string.Join(" ", args.ConvertAll<string>(QuoteArg).ToArray());
            if (commandLine.Length + bin.Length > MaxCommandChars) throw Invalid("command line is too long");
            ProcessStartInfo psi = new ProcessStartInfo
            {
                FileName = bin, Arguments = commandLine, UseShellExecute = false, CreateNoWindow = true,
                RedirectStandardInput = stdinPayload != null,
                RedirectStandardOutput = true, RedirectStandardError = true,
                StandardOutputEncoding = Encoding.UTF8, StandardErrorEncoding = Encoding.UTF8
            };
#endif
            if (stdinPayload != null) AvoidStdinBom();
            Stopwatch clock = Stopwatch.StartNew();
            using (Process proc = new Process())
            {
                proc.StartInfo = psi;
                try { proc.Start(); }
                catch (System.ComponentModel.Win32Exception ex)
                {
                    // NativeErrorCode 2 = ENOENT / ERROR_FILE_NOT_FOUND, 3 = ERROR_PATH_NOT_FOUND.
                    string kind = (ex.NativeErrorCode == 2 || ex.NativeErrorCode == 3) ? "missing" : "spawn";
                    throw new CarteaAdapterException(kind, "cannot start binary: " + bin, -1, ex);
                }
                catch (FileNotFoundException ex)
                {
                    throw new CarteaAdapterException("missing", "binary not found: " + bin, -1, ex);
                }
                Drain stdout = new Drain(proc, proc.StandardOutput.BaseStream, true);
                Drain stderr = new Drain(proc, proc.StandardError.BaseStream, false);
                if (stdinPayload != null) StartWriter(proc.StandardInput, stdinPayload);

                bool done = proc.WaitForExit(_timeoutMs)
                    && stdout.Join(Remaining(clock)) && stderr.Join(Remaining(clock));
                if (!done)
                {
                    TryKill(proc);
                    throw new CarteaAdapterException("timeout", string.Format(
                        CultureInfo.InvariantCulture, "binary exceeded {0} ms", _timeoutMs));
                }
                if (stdout.Overflow) throw new CarteaAdapterException("output_limit", "stdout exceeded 16 MiB");
                if (stdout.Error != null)
                    throw new CarteaAdapterException("io", "failed to read stdout", -1, stdout.Error);
                if (proc.ExitCode != 0)
                {
                    string err = stderr.Text().Trim();
                    if (err.Length > 500) err = err.Substring(0, 500);
                    throw new CarteaAdapterException("exit", string.Format(CultureInfo.InvariantCulture,
                        "binary exited with code {0}: {1}", proc.ExitCode, err), proc.ExitCode, null);
                }
                return stdout.Text();
            }
        }

        // Small grace period lets the pipes finish when the child exits close to the deadline.
        private int Remaining(Stopwatch clock)
        {
            return (int)Math.Max(250L, _timeoutMs - clock.ElapsedMilliseconds);
        }

        // .NET Framework emits a BOM on child stdin when the console code page is UTF-8.
        private static void AvoidStdinBom()
        {
            try
            {
                Encoding e = Console.InputEncoding;
                if (e.CodePage == 65001 && e.GetPreamble().Length > 0) Console.InputEncoding = new UTF8Encoding(false);
            }
            catch (Exception) { } // No usable console: nothing to adjust.
        }

        // Separate thread: a child that never reads stdin must not defeat the timeout.
        private static void StartWriter(StreamWriter stdin, string payload)
        {
            Thread t = new Thread(delegate()
            {
                try
                {
                    byte[] bytes = new UTF8Encoding(false).GetBytes(payload);
                    stdin.BaseStream.Write(bytes, 0, bytes.Length);
                    stdin.BaseStream.Flush();
                }
                catch (Exception) { } // Child closed the pipe early; its exit code tells the story.
                finally
                {
                    try { stdin.Close(); }
                    catch (Exception) { }
                }
            });
            t.IsBackground = true;
            t.Start();
        }

        private static void TryKill(Process proc)
        {
            try { proc.Kill(); proc.WaitForExit(2000); }
            catch (Exception) { } // Already exited.
        }

        private sealed class Drain
        {
            private readonly MemoryStream _buffer;
            private readonly Thread _thread;
            public bool Overflow { get; private set; }
            public Exception Error { get; private set; }

            public Drain(Process proc, Stream source, bool killOnOverflow)
            {
                _buffer = new MemoryStream();
                _thread = new Thread(delegate()
                {
                    try
                    {
                        byte[] chunk = new byte[65536];
                        int n;
                        while ((n = source.Read(chunk, 0, chunk.Length)) > 0)
                        {
                            int keep = Math.Min(n, MaxOutputBytes - (int)_buffer.Length);
                            _buffer.Write(chunk, 0, keep);
                            if (keep < n && !Overflow)
                            {
                                Overflow = true;
                                if (killOnOverflow) TryKill(proc);
                            }
                        }
                    }
                    catch (Exception ex) { Error = ex; }
                });
                _thread.IsBackground = true;
                _thread.Start();
            }

            public bool Join(int ms) { return _thread.Join(ms); }
            public string Text() { return Encoding.UTF8.GetString(_buffer.ToArray()).TrimStart('\uFEFF'); }
        }
    }

    /// <summary>Small JSON reader. Throws FormatException on malformed input.</summary>
    internal static class MiniJson
    {
        private const int MaxDepth = 64;

        public static object Parse(string json)
        {
            if (json == null) throw new FormatException("JSON is null");
            int i = 0;
            object v = Value(json, ref i, 0);
            Skip(json, ref i);
            if (i != json.Length) throw Bad(i);
            return v;
        }

        /// <summary>Returns a complete JSON string literal, including the quotes.</summary>
        public static string EscapeString(string s)
        {
            StringBuilder sb = new StringBuilder("\"");
            foreach (char c in s)
            {
                if (c == '"' || c == '\\') sb.Append('\\').Append(c);
                else if (c == '\n') sb.Append("\\n");
                else if (c == '\r') sb.Append("\\r");
                else if (c == '\t') sb.Append("\\t");
                else if (c < 0x20 || (c >= 0x7F && c <= 0x9F) || c == 0x2028 || c == 0x2029)
                    sb.Append("\\u").Append(((int)c).ToString("x4", CultureInfo.InvariantCulture));
                else sb.Append(c);
            }
            return sb.Append('"').ToString();
        }

        private static FormatException Bad(int i)
        {
            return new FormatException(string.Format(CultureInfo.InvariantCulture, "malformed JSON at offset {0}", i));
        }

        private static void Skip(string s, ref int i)
        {
            while (i < s.Length && (s[i] == ' ' || s[i] == '\t' || s[i] == '\r' || s[i] == '\n')) i++;
        }

        private static bool Eat(string s, ref int i, char c)
        {
            Skip(s, ref i);
            if (i >= s.Length || s[i] != c) return false;
            i++;
            return true;
        }

        private static object Value(string s, ref int i, int depth)
        {
            if (depth > MaxDepth) throw Bad(i);
            Skip(s, ref i);
            if (i >= s.Length) throw Bad(i);
            char c = s[i];
            if (c == '"') return Text(s, ref i);
            if (c == '{')
            {
                i++;
                Dictionary<string, object> d = new Dictionary<string, object>(StringComparer.Ordinal);
                if (Eat(s, ref i, '}')) return d;
                do
                {
                    Skip(s, ref i);
                    string key = Text(s, ref i);
                    if (!Eat(s, ref i, ':')) throw Bad(i);
                    d[key] = Value(s, ref i, depth + 1);
                } while (Eat(s, ref i, ','));
                if (!Eat(s, ref i, '}')) throw Bad(i);
                return d;
            }
            if (c == '[')
            {
                i++;
                List<object> l = new List<object>();
                if (Eat(s, ref i, ']')) return l;
                do { l.Add(Value(s, ref i, depth + 1)); } while (Eat(s, ref i, ','));
                if (!Eat(s, ref i, ']')) throw Bad(i);
                return l;
            }
            if (Word(s, ref i, "true")) return true;
            if (Word(s, ref i, "false")) return false;
            if (Word(s, ref i, "null")) return null;
            int start = i;
            while (i < s.Length && "+-.eE0123456789".IndexOf(s[i]) >= 0) i++;
            double n;
            if (i == start || !double.TryParse(s.Substring(start, i - start),
                    NumberStyles.AllowLeadingSign | NumberStyles.AllowDecimalPoint | NumberStyles.AllowExponent,
                    CultureInfo.InvariantCulture, out n) || double.IsInfinity(n))
                throw Bad(start);
            return n;
        }

        private static bool Word(string s, ref int i, string word)
        {
            if (string.CompareOrdinal(s, i, word, 0, word.Length) != 0) return false;
            i += word.Length;
            return true;
        }

        private static string Text(string s, ref int i)
        {
            if (i >= s.Length || s[i] != '"') throw Bad(i);
            i++;
            StringBuilder sb = new StringBuilder();
            while (i < s.Length)
            {
                char c = s[i++];
                if (c == '"') return sb.ToString();
                if (c < 0x20) throw Bad(i - 1);
                if (c != '\\') { sb.Append(c); continue; }
                if (i >= s.Length) break;
                char e = s[i++];
                if (e == 'u')
                {
                    int code;
                    if (i + 4 > s.Length || !int.TryParse(s.Substring(i, 4), NumberStyles.AllowHexSpecifier,
                            CultureInfo.InvariantCulture, out code))
                        throw Bad(i);
                    sb.Append((char)code);
                    i += 4;
                    continue;
                }
                int k = "\"\\/bfnrt".IndexOf(e);
                if (k < 0) throw Bad(i - 1);
                sb.Append("\"\\/\b\f\n\r\t"[k]);
            }
            throw Bad(i);
        }
    }
}
