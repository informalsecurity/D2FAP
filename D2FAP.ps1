<#
    .Synopsis
        D2FAP - turns collected forensic triage artifacts from many systems into one prioritised timeline.
    .Description
        Parses event logs, $MFT, $UsnJrnl, registry hives, Amcache, Prefetch, browser history, shellbags and PowerShell
        history for every collected system, applies the YAML signatures, and writes a unified timeline plus a triage report.
        One background job is used per system. This is triage, not a forensically complete review.
    .Example
        .\D2FAP.ps1 -Config C:\Cases\config.json
    .Example
        .\D2FAP.ps1
        Prompts for everything the config file would have supplied.
    .Parameter Config
        JSON file with configuration options filled out
    .Parameter HashIt
        "true" adds the ID, FHash and FirstSigHost columns. Exact duplicate events are now always removed.
    .Notes
        Does NOT collect artifacts. Use KAPE, LRC, GRR etc. and put each system in its own folder (SYSTEM1_date\...) under
        one directory, or put KAPE .vhdx containers there. All times in the output are UTC unless the column says otherwise.
        Nothing is written to, renamed in, or moved within the evidence folders.
#>
#Requires -Version 5.0
[CmdletBinding()]
Param(
    [Alias("C")] [string]$Config,
    [Alias("H")] [string]$HashIt
)

$ErrorActionPreference = 'Stop'
$RunTimer = [Diagnostics.Stopwatch]::StartNew()
function Say([string]$Text, [string]$Color = 'Gray') {
    Write-Host "$(Get-Date -Format 'yyyy-MM-dd HH:mm:ss'): ## $Text" -ForegroundColor $Color
    if ($script:scriptlog) { "[$(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')] $Text" | Out-File $script:scriptlog -Append -Encoding utf8 }
}

#region ------------------------------------------------------------ configuration
$global_config = $null
if ($Config) {
    if (!(Test-Path -LiteralPath $Config)) { throw "Config file not found: $Config" }
    $raw = Get-Content -LiteralPath $Config -Raw
    try { $global_config = $raw | ConvertFrom-Json }
    catch {
        # tolerate the "#" comments shown in the README example
        $clean = ($raw -split "`r?`n" | ForEach-Object { $_ -replace '^(\s*(["''])[^"'']+\2\s*:\s*(["'']).*?\3\s*,?)\s*#.*$', '$1' }) -join "`n"
        $global_config = $clean | ConvertFrom-Json
    }
}
# A missing key, a null and an empty string all mean "not set"
function Cfg([string]$Name, [string]$Default = '') {
    if ($global_config -and $global_config.PSObject.Properties[$Name] -and "$($global_config.$Name)".Trim() -ne '') { return "$($global_config.$Name)".Trim() }
    return $Default
}
function Split-List([string]$Text) { @($Text -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ } | Select-Object -Unique) }

function Read-FolderBrowserDialog([string]$Message) {
    $app = New-Object -ComObject Shell.Application
    $folder = $app.BrowseForFolder(0, $Message, 512, '')
    $path = if ($folder) { $folder.Self.Path } else { '' }
    [void][Runtime.InteropServices.Marshal]::ReleaseComObject($app)
    return $path
}
function Read-IncidentTime([string]$Which) {
    while ($true) {
        $answer = Read-Host -Prompt "$Which of the incident, e.g. 11/21/2026 9:56:44 AM (your local time)"
        try { return (Get-Date $answer).ToUniversalTime() } catch { Write-Host "Could not read '$answer' as a date and time" -ForegroundColor Yellow }
    }
}
#endregion

#region ------------------------------------------------------------ YAML signatures
# Reads the D2FAP signature format. Values are kept exactly as typed: a full YAML parser turns 0x1010 into 4112.
function Read-Signature([string]$Path) {
    $sig = @{}; $key = $null; $sub = $null; $n = 0
    $unquote = {
        param($v)
        $v = $v.Trim()
        if ($v.Length -ge 2 -and $v[0] -eq '"' -and $v[-1] -eq '"') { return $v.Substring(1, $v.Length - 2).Replace('\"', '"').Replace('\\', '\') }
        if ($v.Length -ge 2 -and $v[0] -eq "'" -and $v[-1] -eq "'") { return $v.Substring(1, $v.Length - 2).Replace("''", "'") }
        return ($v -replace '\s+#.*$', '')
    }
    foreach ($line in [IO.File]::ReadAllLines($Path)) {
        $n++
        if ($line -match '^\s*(#.*)?$' -or $line -match '^(---|\.\.\.)\s*$') { continue }
        if ($line -match '^\s*-(\s+(.*))?$') {
            $item = & $unquote "$($Matches[2])"
            if ($item -eq '' -or !$key) { continue }
            if ($sub) { $sig[$key][$sub] = @($sig[$key][$sub]) + $item }
            elseif ($sig[$key] -isnot [hashtable]) { $sig[$key] = @($sig[$key] | Where-Object { $_ -ne '' -and $null -ne $_ }) + $item }
        }
        elseif ($line -match '^([A-Za-z_][\w ]*?)\s*:(\s+(.*))?$') { $key = $Matches[1].ToLower(); $sub = $null; $sig[$key] = & $unquote "$($Matches[3])" }
        elseif ($line -match '^\s+([A-Za-z_][\w ]*?)\s*:(\s+(.*))?$' -and $key) {
            $sub = $Matches[1]; $val = "$($Matches[3])".Trim()
            if ($sig[$key] -isnot [hashtable]) { $sig[$key] = @{} }
            if ($val -match '^\[(.*)\]$') { $sig[$key][$sub] = @($Matches[1] -split ',' | ForEach-Object { & $unquote $_ }) }
            elseif ($val) { $sig[$key][$sub] = @(& $unquote $val) } else { $sig[$key][$sub] = @() }
        }
        else { Say "WARNING: line $n not understood in $Path : $line" 'Yellow' }
    }
    if (!$sig['detection'] -or !$sig['filename']) { Say "WARNING: skipped $Path - it needs at least 'detection' and 'filename'" 'Yellow'; return }
    return $sig
}
function Get-DefaultSeverity($Sig, [bool]$IsFile, [bool]$All) {
    $d = "$($Sig['detection'])"; $c = "$($Sig['category'])"; $t = "$($Sig['tags'])"
    if ($d -match 'LNK Created') { return 'Info' }
    if ($d -match '^Web History') { return 'Low' }
    if ($IsFile -and $All) { if ($d -match 'Startup|DOCM|XLSM|DUMP') { return 'Medium' } else { return 'Low' } }
    if ($d -match '^(Malware Detection|Defense Evasion - Windows Defender)') { return 'High' }
    switch -Regex ($c) {
        'Credential Theft|Privilege Escalation|Defense Evasion|Impact' { return 'High' }
        'Command and Control|Exfiltration|Lateral Movement|Persistence|Collection|Initial Access' { return 'Medium' }
        'Informational' { return 'Info' }
        'Discovery' { return 'Low' }
    }
    if ($t -match 'Cobalt|Mimikatz') { return 'High' }
    return 'Medium'
}
function New-SigTable($Raw) {
    $names = @(Split-List "$($Raw['filename'])"); $isFile = @($names | Where-Object { $_ -eq 'MFT' }).Count -gt 0; $all = "$($Raw['operator'])" -eq 'all'
    $ids = @(foreach ($i in ("$(@($Raw['id']) -join ',')" -split ',')) { $x = 0; if ([int]::TryParse($i.Trim(), [ref]$x)) { $x } })
    $sev = "$($Raw['severity'])"; if ($sev -notmatch '^(Critical|High|Medium|Low|Info)$') { $sev = Get-DefaultSeverity $Raw $isFile $all }
    $provider = "$($Raw['providername'])"; if ($provider -eq 'MFT') { $provider = '' }
    $fields = @{}; if ($Raw['fields'] -is [hashtable]) { $fields = $Raw['fields'] }
    @{ Detection = "$($Raw['detection'])"; Source = "$($Raw['source'])"; Category = "$($Raw['category'])"; Tags = (@($Raw['tags']) -join ','); Severity = $sev; Provider = $provider
       All = $all; Ids = $ids; FileNames = $names; Terms = @($Raw['signatures'] | Where-Object { $_ }); Exclude = @($Raw['exclude'] | Where-Object { $_ }); Fields = $fields; Mode = 0 }
}
# Event IDs that only ever exist in one log. A rule pointed at the wrong log never fires and gives no error.
$IdHome = @{ 1102 = 'Security.evtx'; 4624 = 'Security.evtx'; 4625 = 'Security.evtx'; 4648 = 'Security.evtx'; 4688 = 'Security.evtx'; 4697 = 'Security.evtx'; 4698 = 'Security.evtx'; 4720 = 'Security.evtx'; 4724 = 'Security.evtx'; 4732 = 'Security.evtx'; 5136 = 'Security.evtx'; 5140 = 'Security.evtx'; 5145 = 'Security.evtx'; 5156 = 'Security.evtx'; 104 = 'System.evtx'; 7034 = 'System.evtx'; 7045 = 'System.evtx' }
function Test-SigLog($Sig, [string]$Path) {
    $logs = @($Sig.FileNames | Where-Object { $_ -match '^(Security|System|Application)(\.evtx)?$' })
    if ($logs.Count -eq 0) { return }
    $dead = @($Sig.Ids | Where-Object { $need = $IdHome[[int]$_]; $need -and !($logs | Where-Object { $need -like "$_*" }) })
    if ($dead.Count) { Say "WARNING: $(Split-Path $Path -Leaf): event ID $($dead -join ',') is never in $($logs -join ',') - it belongs in $((@($dead | ForEach-Object { $IdHome[[int]$_] }) | Select-Object -Unique) -join ',')" 'Yellow' }
}
#endregion

#region ------------------------------------------------------------ parsing engine
# Compiled at start-up by PowerShell itself (Add-Type). It is C# because the inner loops look at every
# record of every log and $MFT, which is where interpreted PowerShell spent nearly all of its time.
$EngineSource = @'
using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;

namespace D2FAP
{
    // ---------------------------------------------------------------- signatures
    public class Sig
    {
        public string Detection = "", Source = "", Category = "", Tags = "", Severity = "", Provider = "";
        public bool All;                       // operator: all / any
        public int[] Ids = new int[0];         // empty = every event ID
        public string[] FileNames = new string[0];
        public string[] Terms = new string[0];
        public string[] Exclude = new string[0];
        public Dictionary<string, string[]> Fields = new Dictionary<string, string[]>(StringComparer.OrdinalIgnoreCase);
        public int Mode;                       // 0 substring, 1 whole word, 2 whole file name
        public void AddField(string name, string[] values) { Fields[name] = values; }
        public bool IsFile { get { return FileNames.Any(f => f.Equals("MFT", StringComparison.OrdinalIgnoreCase)); } }
        public bool IsBrowser { get { return FileNames.Any(f => f.Equals("BrowserHistory", StringComparison.OrdinalIgnoreCase)); } }
        public bool AppliesToLog(string fileName)
        {
            foreach (string f in FileNames)
            {
                if (f.Length == 0 || f.Equals("MFT", StringComparison.OrdinalIgnoreCase)) continue;
                if (f.IndexOf('*') >= 0)
                {
                    if (Regex.IsMatch(fileName, Regex.Escape(f).Replace("\\*", ".*"), RegexOptions.IgnoreCase)) return true;
                }
                else if (fileName.IndexOf(f, StringComparison.OrdinalIgnoreCase) >= 0) return true;
            }
            return false;
        }
    }

    // Aho-Corasick: one pass over the text finds every term of every signature.
    public class Matcher
    {
        public readonly List<Sig> Sigs;
        readonly int[][] sigTerms;
        readonly int[][] sigExcl;
        readonly List<string> terms = new List<string>();
        readonly Dictionary<string, int> termIds = new Dictionary<string, int>(StringComparer.Ordinal);
        readonly ushort[] cls = new ushort[65536];
        readonly int nc;
        readonly int[] next;
        readonly int[] outTerm;   // term ending at this node, or -1
        readonly int[] outLink;   // next node on the suffix chain that ends a term, or 0

        public class State { public int[] Gen; public byte[] Bits; public int G; }

        public Matcher(IEnumerable<Sig> sigs)
        {
            Sigs = sigs.ToList();
            sigTerms = new int[Sigs.Count][]; sigExcl = new int[Sigs.Count][];
            for (int i = 0; i < Sigs.Count; i++)
            {
                sigTerms[i] = Sigs[i].Terms.Where(t => !string.IsNullOrEmpty(t)).Select(t => Id(t)).ToArray();
                sigExcl[i] = Sigs[i].Exclude.Where(t => !string.IsNullOrEmpty(t)).Select(t => Id(t)).ToArray();
            }
            int c = 1;
            foreach (string t in terms) foreach (char ch in t) if (cls[ch] == 0) cls[ch] = (ushort)c++;
            for (int i = 0; i < 65536; i++) { char l = char.ToLowerInvariant((char)i); if (l != (char)i && cls[l] != 0) cls[i] = cls[l]; }
            nc = c;
            int max = 1 + terms.Sum(t => t.Length);
            int[] g = new int[max * nc]; for (int i = 0; i < g.Length; i++) g[i] = -1;
            outTerm = new int[max]; outLink = new int[max]; int[] fail = new int[max];
            for (int i = 0; i < max; i++) outTerm[i] = -1;
            int n = 1;
            for (int t = 0; t < terms.Count; t++)
            {
                int s = 0;
                foreach (char ch in terms[t]) { int k = s * nc + cls[ch]; if (g[k] < 0) g[k] = n++; s = g[k]; }
                outTerm[s] = t;
            }
            Queue<int> q = new Queue<int>();
            for (int a = 0; a < nc; a++) { if (g[a] < 0) g[a] = 0; else q.Enqueue(g[a]); }
            while (q.Count > 0)
            {
                int s = q.Dequeue();
                outLink[s] = outTerm[fail[s]] >= 0 ? fail[s] : outLink[fail[s]];
                for (int a = 0; a < nc; a++)
                {
                    int k = s * nc + a;
                    if (g[k] < 0) g[k] = g[fail[s] * nc + a];
                    else { fail[g[k]] = g[fail[s] * nc + a]; q.Enqueue(g[k]); }
                }
            }
            next = g;
        }
        int Id(string t)
        {
            char[] a = t.ToCharArray(); for (int i = 0; i < a.Length; i++) a[i] = char.ToLowerInvariant(a[i]);
            t = new string(a);
            int id; if (!termIds.TryGetValue(t, out id)) { id = terms.Count; termIds[t] = id; terms.Add(t); }
            return id;
        }
        public State NewState() { return new State { Gen = new int[terms.Count + 1], Bits = new byte[terms.Count + 1], G = 0 }; }
        static bool Word(char c) { return char.IsLetterOrDigit(c) || c == '_'; }

        public void Scan(string text, State st)
        {
            st.G++;
            int s = 0, len = text.Length;
            for (int i = 0; i < len; i++)
            {
                s = next[s * nc + cls[text[i]]];
                if (s == 0) continue;
                for (int o = outTerm[s] >= 0 ? s : outLink[s]; o != 0; o = outLink[o])
                {
                    int t = outTerm[o]; int b = i - terms[t].Length; int e = i + 1;
                    byte bits = 1;
                    bool endOk = e >= len || !Word(text[e]);
                    if (endOk && (b < 0 || !Word(text[b]))) bits |= 2;
                    if (endOk && (b < 0 || !(Word(text[b]) || text[b] == '-' || text[b] == '.'))) bits |= 4;
                    if (st.Gen[t] != st.G) { st.Gen[t] = st.G; st.Bits[t] = bits; } else st.Bits[t] |= bits;
                }
            }
        }
        // field names (for example GrantedAccess) can satisfy a term of an "all" signature
        public bool IsTerm(string name, out int id) { return termIds.TryGetValue(name.ToLowerInvariant(), out id); }

        // null = no match. "" = matched with no specific term. Otherwise the matched terms.
        public string Eval(int i, State st, ICollection<int> fieldNameTerms)
        {
            Sig s = Sigs[i]; int[] ts = sigTerms[i]; int bit = 1 << s.Mode;
            foreach (int x in sigExcl[i]) if (st.Gen[x] == st.G) return null;
            if (ts.Length == 0) return "";
            if (s.All)
            {
                foreach (int t in ts)
                {
                    if (st.Gen[t] == st.G && (st.Bits[t] & bit) != 0) continue;
                    if (fieldNameTerms != null && fieldNameTerms.Contains(t)) continue;
                    return null;
                }
                return "";
            }
            string r = null;
            for (int k = 0; k < ts.Length; k++)
                if (st.Gen[ts[k]] == st.G && (st.Bits[ts[k]] & bit) != 0) r = (r == null ? "" : r + " - ") + s.Terms.Where(x => !string.IsNullOrEmpty(x)).ElementAt(k).Trim();
            return r;
        }
        public bool HasTerms(int i) { return sigTerms[i].Length > 0 || sigExcl[i].Length > 0; }
    }

    // ---------------------------------------------------------------- helpers
    public static class U
    {
        public static ushort U16(byte[] b, int o) { return (ushort)(b[o] | b[o + 1] << 8); }
        public static uint U32(byte[] b, int o) { return (uint)(b[o] | b[o + 1] << 8 | b[o + 2] << 16 | b[o + 3] << 24); }
        public static int I32(byte[] b, int o) { return b[o] | b[o + 1] << 8 | b[o + 2] << 16 | b[o + 3] << 24; }
        public static long I64(byte[] b, int o) { return (long)((ulong)U32(b, o) | (ulong)U32(b, o + 4) << 32); }
        const long Epoch = 504911232000000000L; // ticks at 1601-01-01
        public static long Ft(byte[] b, int o)
        {
            long v = I64(b, o);
            return (v <= 0 || v > 2650467743999999999L) ? 0 : v + Epoch;
        }
        public static string Iso(long ticks) { return ticks <= 0 ? "" : new DateTime(ticks).ToString("yyyy-MM-ddTHH:mm:ss", CultureInfo.InvariantCulture); }
        public static FileStream Open(string p, int buf) { return new FileStream(p, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, buf, FileOptions.SequentialScan); }
        public static byte[] ReadAll(string p)
        {
            using (FileStream f = Open(p, 1 << 16))
            {
                byte[] b = new byte[f.Length]; int o = 0, n;
                while (o < b.Length && (n = f.Read(b, o, b.Length - o)) > 0) o += n;
                return b;
            }
        }
        public static string Csv(string s)
        {
            if (s == null) return "\"\"";
            // stop spreadsheets from running evidence as a formula
            if (s.Length > 0 && (s[0] == '=' || s[0] == '@' || s[0] == '+' || s[0] == '-') && s.Length > 1) s = "'" + s;
            if (s.Length > 32000) s = s.Substring(0, 32000) + " [TRUNCATED - see original record]";
            if (s.IndexOf('\0') >= 0) s = s.Replace("\0", "");
            return "\"" + s.Replace("\"", "\"\"") + "\"";
        }
        static readonly Regex rxUser = new Regex(@"[\\/](?:Users|Documents and Settings)[\\/]([^\\/]+)[\\/]", RegexOptions.IgnoreCase | RegexOptions.RightToLeft);
        public static string UserFromPath(string p)
        {
            Match m = rxUser.Match(p); if (m.Success) return m.Groups[1].Value;
            string n = Base(p);
            m = Regex.Match(n, @"^(.+?)_(?:NTUSER|UsrClass)\.DAT", RegexOptions.IgnoreCase); if (m.Success) return m.Groups[1].Value;
            m = Regex.Match(p, @"[\\/]CopiedFiles[\\/][^\\/]+[\\/]([^\\/]+)[\\/]", RegexOptions.IgnoreCase);
            if (m.Success) return m.Groups[1].Value;
            int c = p.Length - n.Length - 1; return c > 0 ? Base(p.Substring(0, c)) : "";
        }
        // Path.GetFileName throws on .NET Framework when a name holds characters such as | or "
        public static string Base(string p) { return p.Substring(p.LastIndexOfAny(new[] { '\\', '/' }) + 1); }
        public static string Sha(string s)
        {
            using (SHA256 h = SHA256.Create()) return BitConverter.ToString(h.ComputeHash(Encoding.UTF8.GetBytes(s))).Replace("-", "");
        }
        public static ulong Fnv(ulong h, string s)
        {
            if (s != null) for (int i = 0; i < s.Length; i++) { h ^= s[i]; h *= 1099511628211UL; }
            return (h ^ 0xffff) * 1099511628211UL;
        }
    }

    // ---------------------------------------------------------------- EVTX (binary XML) reader
    public class Evt
    {
        public int Id; public string Provider = "", Source2 = "", Computer = "", Channel = "", Sid = ""; public long Time, Rec;
        public List<string> Names = new List<string>(), Values = new List<string>();
        public string Get(string n)
        {
            for (int i = 0; i < Names.Count; i++) if (Names[i].Equals(n, StringComparison.OrdinalIgnoreCase)) return Values[i];
            return "";
        }
        public string ValueText() { return string.Join("\n", Values); }
        public string Notes()
        {
            StringBuilder sb = new StringBuilder();
            for (int i = 0; i < Names.Count; i++) { if (i > 0) sb.Append("\r\n"); sb.Append(Names[i]).Append(": ").Append(Values[i]); }
            return sb.ToString();
        }
    }

    public class EvtxReader
    {
        struct Sub { public int Off, Size; public byte Type; }
        byte[] c; Dictionary<int, string> names = new Dictionary<int, string>();
        Evt ev; Func<int, bool> want; bool abort; int depth;
        string[] stack = new string[64]; bool[] child = new bool[64]; string[] dataName = new string[64];
        StringBuilder[] text = new StringBuilder[64];
        bool inAttr; string attrName; StringBuilder attrVal = new StringBuilder(); long lastFt; int dataNo; int nest;
        public long Records, Errors, BadChunks;
        public EvtxReader() { for (int i = 0; i < 64; i++) text[i] = new StringBuilder(); }

        public void Read(string path, Func<int, bool> wantId, Action<Evt> cb)
        {
            want = wantId; c = new byte[65536];
            using (FileStream f = U.Open(path, 1 << 20))
            {
                byte[] h = new byte[4096];
                if (f.Read(h, 0, 4096) < 4096 || Encoding.ASCII.GetString(h, 0, 7) != "ElfFile") throw new InvalidDataException("not an EVTX file");
                while (true)
                {
                    int got = 0, n; while (got < 65536 && (n = f.Read(c, got, 65536 - got)) > 0) got += n;
                    if (got < 512) break;
                    if (got < 65536) Array.Clear(c, got, 65536 - got);
                    if (Encoding.ASCII.GetString(c, 0, 7) != "ElfChnk") { bool any = false; for (int i = 0; i < 512; i++) if (c[i] != 0) { any = true; break; } if (any) BadChunks++; continue; }
                    names.Clear();
                    int end = (int)Math.Min(65536u, U.U32(c, 48)); if (end < 512) end = 65536;
                    int p = 512;
                    while (p + 28 <= end)
                    {
                        if (U.U32(c, p) != 0x00002a2a) break;
                        int size = U.I32(c, p + 4); if (size < 28 || p + size > 65536) break;
                        Records++;
                        ev = new Evt(); ev.Rec = U.I64(c, p + 8); long written = U.Ft(c, p + 16);
                        abort = false; depth = 0; inAttr = false; dataNo = 0; nest = 0;
                        bool ok = true;
                        try { Walk(p + 24, p + size - 4, false, null); }
                        catch (Exception) { Errors++; ok = ev.Id != 0 && ev.Names.Count > 0; }
                        if (ok && !abort && want(ev.Id)) { if (ev.Time == 0) ev.Time = written; cb(ev); }
                        p += size;
                    }
                }
            }
        }
        string Str(int off, int chars)
        {
            if (off + chars * 2 > 65536) throw new InvalidDataException();
            return Encoding.Unicode.GetString(c, off, chars * 2);
        }
        string Name(ref int p)
        {
            int off = U.I32(c, p); p += 4; string s;
            if (off < 0 || off > 65528) throw new InvalidDataException();
            int len = U.U16(c, off + 6);
            if (off == p) p += 8 + len * 2 + 2;
            if (!names.TryGetValue(off, out s)) { s = Str(off + 8, len); names[off] = s; }
            return s;
        }
        void Walk(int p, int end, bool dep, Sub[] subs)
        {
            if (++nest > 24) throw new InvalidDataException();
            while (p < end && !abort)
            {
                byte tk = c[p++];
                switch (tk)
                {
                    case 0x00: nest--; return;
                    case 0x0f: p += 3; break;
                    case 0x01:
                    case 0x41:
                        if (dep) p += 2;
                        p += 4;
                        { string n = Name(ref p); if (tk == 0x41) p += 4; Push(n); }
                        break;
                    case 0x02: EndAttr(); break;
                    case 0x03: EndAttr(); Pop(); break;
                    case 0x04: Pop(); break;
                    case 0x06:
                    case 0x46: EndAttr(); attrName = Name(ref p); attrVal.Length = 0; inAttr = true; break;
                    case 0x05:
                    case 0x45:
                        {
                            byte ty = c[p++];
                            if (ty == 1) { int n = U.U16(c, p); p += 2; Put(Str(p, n)); p += n * 2; }
                            else { int z = Fixed(ty); if (z == 0) throw new InvalidDataException(); Put(Val(p, z, ty)); p += z; }
                        }
                        break;
                    case 0x07:
                    case 0x47: { int n = U.U16(c, p); p += 2; Put(Str(p, n)); p += n * 2; } break;
                    case 0x08:
                    case 0x48: Put(((char)U.U16(c, p)).ToString()); p += 2; break;
                    case 0x09:
                    case 0x49:
                        { string n = Name(ref p); Put(n == "amp" ? "&" : n == "lt" ? "<" : n == "gt" ? ">" : n == "quot" ? "\"" : n == "apos" ? "'" : ""); }
                        break;
                    case 0x0a: Name(ref p); break;
                    case 0x0b: { int n = U.U16(c, p); p += 2 + n * 2; } break;
                    case 0x0d:
                    case 0x0e:
                        {
                            int id = U.U16(c, p); p += 3;
                            if (subs == null || id >= subs.Length) break;
                            Sub s = subs[id];
                            if (s.Size == 0 || s.Type == 0) break;
                            if (s.Type == 0x21) { Walk(s.Off, s.Off + s.Size, false, null); }
                            else Put(Val(s.Off, s.Size, s.Type));
                        }
                        break;
                    case 0x0c: p = Template(p); break;
                    default: throw new InvalidDataException();
                }
            }
            nest--;
        }
        int Template(int p)
        {
            p += 5; int def = U.I32(c, p); p += 4;
            if (def < 0 || def + 24 > 65536) throw new InvalidDataException();
            int dsz = U.I32(c, def + 20);
            if (def == p) p += 24 + dsz;
            int n = U.I32(c, p); p += 4; if (n < 0 || n > 4096 || p + n * 4 > 65536) throw new InvalidDataException();
            Sub[] a = new Sub[n]; int v = p + n * 4;
            for (int i = 0; i < n; i++)
            {
                a[i].Size = U.U16(c, p); a[i].Type = c[p + 2]; a[i].Off = v; v += a[i].Size; p += 4;
                if (v > 65536) throw new InvalidDataException();
            }
            Walk(def + 24, def + 24 + dsz, true, a);
            return v;
        }
        void Push(string n)
        {
            if (depth >= 63) throw new InvalidDataException();
            if (depth > 0) child[depth - 1] = true;
            stack[depth] = n; child[depth] = false; dataName[depth] = null; text[depth].Length = 0; depth++;
        }
        void Put(string s) { if (inAttr) attrVal.Append(s); else if (depth > 0) text[depth - 1].Append(s); }
        void EndAttr()
        {
            if (!inAttr) return; inAttr = false;
            string e = stack[depth - 1], v = attrVal.ToString();
            if (depth >= 3 && stack[1] == "System")
            {
                if (e == "Provider") { if (attrName == "Name") ev.Provider = v; else if (attrName == "EventSourceName") ev.Source2 = v; }
                else if (e == "TimeCreated" && attrName == "SystemTime")
                {
                    DateTime d;
                    if (lastFt != 0) ev.Time = lastFt;
                    else if (DateTime.TryParse(v, CultureInfo.InvariantCulture, DateTimeStyles.AdjustToUniversal | DateTimeStyles.AssumeUniversal, out d)) ev.Time = d.Ticks;
                }
                else if (e == "Security" && attrName == "UserID") ev.Sid = v;
            }
            else if (attrName == "Name") dataName[depth - 1] = v;
            lastFt = 0;
        }
        void Pop()
        {
            if (depth == 0) throw new InvalidDataException();
            depth--; string n = stack[depth];
            if (depth == 1 && n == "System") { if (!want(ev.Id)) abort = true; return; }
            if (depth < 2 || child[depth]) { return; }
            string v = text[depth].ToString();
            if (stack[1] == "System")
            {
                if (n == "EventID") int.TryParse(v, out ev.Id);
                else if (n == "Channel") ev.Channel = v;
                else if (n == "Computer") ev.Computer = v;
                else if (n == "EventRecordID") { long r; if (long.TryParse(v, out r)) ev.Rec = r; }
                return;
            }
            if (stack[1] == "RenderingInfo") return;
            string k = dataName[depth]; if (k == null) k = n == "Data" ? "Data" + (++dataNo) : n;
            v = v.TrimEnd('\0', ' ', '\r', '\n'); if (v.Length == 0) return;
            ev.Names.Add(k); ev.Values.Add(v);
        }
        static int Fixed(byte t)
        {
            switch (t) { case 3: case 4: return 1; case 5: case 6: return 2; case 7: case 8: case 0xb: case 0xd: case 0x14: return 4; case 9: case 0xa: case 0xc: case 0x11: case 0x15: return 8; case 0xf: case 0x12: return 16; }
            return 0;
        }
        string Val(int o, int z, byte t)
        {
            CultureInfo ic = CultureInfo.InvariantCulture;
            if ((t & 0x80) != 0)
            {
                byte b = (byte)(t & 0x7f);
                if (b == 1) return Str(o, z / 2).TrimEnd('\0').Replace("\0", "\n");
                if (b == 2) return Encoding.Default.GetString(c, o, z).TrimEnd('\0').Replace("\0", "\n");
                int w = Fixed(b); if (w == 0) return Hex(o, z);
                StringBuilder sb = new StringBuilder(); for (int i = 0; i + w <= z; i += w) { if (i > 0) sb.Append(","); sb.Append(Val(o + i, w, b)); } return sb.ToString();
            }
            if (t != 1 && t != 2 && t != 0xe && t != 0x13 && t != 0x10 && Fixed(t) > z) return Hex(o, z);
            switch (t)
            {
                case 0: return "";
                case 1: return Str(o, z / 2).TrimEnd('\0');
                case 2: return Encoding.Default.GetString(c, o, z).TrimEnd('\0');
                case 3: return ((sbyte)c[o]).ToString(ic);
                case 4: return c[o].ToString(ic);
                case 5: return ((short)U.U16(c, o)).ToString(ic);
                case 6: return U.U16(c, o).ToString(ic);
                case 7: return U.I32(c, o).ToString(ic);
                case 8: return U.U32(c, o).ToString(ic);
                case 9: return U.I64(c, o).ToString(ic);
                case 0xa: return ((ulong)U.I64(c, o)).ToString(ic);
                case 0xb: return BitConverter.ToSingle(c, o).ToString(ic);
                case 0xc: return BitConverter.ToDouble(c, o).ToString(ic);
                case 0xd: return U.U32(c, o) != 0 ? "true" : "false";
                case 0xf: { byte[] g = new byte[16]; Buffer.BlockCopy(c, o, g, 0, 16); return "{" + new Guid(g).ToString().ToUpperInvariant() + "}"; }
                case 0x10: return z == 8 ? "0x" + U.I64(c, o).ToString("x", ic) : z == 4 ? "0x" + U.U32(c, o).ToString("x", ic) : Hex(o, z);
                case 0x11: lastFt = U.Ft(c, o); return lastFt == 0 ? "" : new DateTime(lastFt).ToString("yyyy-MM-ddTHH:mm:ss.fffffffZ", ic);
                case 0x12:
                    {
                        int y = U.U16(c, o), mo = U.U16(c, o + 2), d = U.U16(c, o + 6), hh = U.U16(c, o + 8), mi = U.U16(c, o + 10), ss = U.U16(c, o + 12);
                        return string.Format(ic, "{0:0000}-{1:00}-{2:00}T{3:00}:{4:00}:{5:00}Z", y, mo, d, hh, mi, ss);
                    }
                case 0x13: return Sid(c, o, z);
                case 0x14: return "0x" + U.U32(c, o).ToString("x", ic);
                case 0x15: return "0x" + U.I64(c, o).ToString("x", ic);
                default: return Hex(o, z);
            }
        }
        string Hex(int o, int z) { StringBuilder s = new StringBuilder(); for (int i = 0; i < Math.Min(z, 1024); i++) s.Append(c[o + i].ToString("X2")); return s.ToString(); }
        public static string Sid(byte[] b, int o, int z)
        {
            if (z < 8) return ""; int n = b[o + 1]; if (8 + n * 4 > z) return "";
            long a = 0; for (int i = 2; i < 8; i++) a = a << 8 | b[o + i];
            StringBuilder s = new StringBuilder("S-" + b[o] + "-" + a); for (int i = 0; i < n; i++) s.Append("-").Append(U.U32(b, o + 8 + i * 4)); return s.ToString();
        }
    }

    // ---------------------------------------------------------------- $MFT reader
    public class Mft
    {
        public int Count; public string[] Name; public int[] Parent; public ushort[] PSeq, Seq; public byte[] Flags; // 1 in use, 2 dir, 4 present
        public long[] Born, Mod, Chg, Acc, FnBorn, Size; public Dictionary<int, string> Zone = new Dictionary<int, string>();
        Dictionary<int, string> dirs = new Dictionary<int, string>(); byte[] ns;
        public long BadRecords;
        public Mft(string path)
        {
            using (FileStream f = U.Open(path, 1 << 20))
            {
                byte[] h = new byte[65536]; int hn = f.Read(h, 0, h.Length), ho = 0; // tolerate damaged first records
                while (ho + 1024 <= hn && Encoding.ASCII.GetString(h, ho, 4) != "FILE") ho += 1024;
                if (ho + 1024 > hn) throw new InvalidDataException("not an $MFT file");
                int rs = U.I32(h, ho + 0x1c); if (rs != 1024 && rs != 4096) rs = 1024;
                f.Position = 0; Count = (int)(f.Length / rs);
                Name = new string[Count]; Parent = new int[Count]; PSeq = new ushort[Count]; Seq = new ushort[Count]; Flags = new byte[Count]; ns = new byte[Count];
                Born = new long[Count]; Mod = new long[Count]; Chg = new long[Count]; Acc = new long[Count]; FnBorn = new long[Count]; Size = new long[Count];
                byte[] buf = new byte[rs * 1024]; int rec = 0;
                while (rec < Count)
                {
                    int got = 0, n; while (got < buf.Length && (n = f.Read(buf, got, buf.Length - got)) > 0) got += n;
                    if (got < rs) break;
                    for (int o = 0; o + rs <= got && rec < Count; o += rs, rec++)
                    {
                        if (buf[o] != 'F' || buf[o + 1] != 'I' || buf[o + 2] != 'L' || buf[o + 3] != 'E') continue;
                        try { Rec(buf, o, rs, rec); } catch (Exception) { BadRecords++; }
                    }
                }
            }
        }
        void Rec(byte[] b, int o, int rs, int rec)
        {
            int uo = U.U16(b, o + 4), uc = U.U16(b, o + 6); // fixups
            for (int i = 1; i < uc && i * 512 <= rs; i++) { b[o + i * 512 - 2] = b[o + uo + i * 2]; b[o + i * 512 - 1] = b[o + uo + i * 2 + 1]; }
            int fl = U.U16(b, o + 0x16); long bas = U.I64(b, o + 0x20) & 0xFFFFFFFFFFFFL; int t = rec;
            if (bas != 0) { if (bas >= Count) return; t = (int)bas; }
            else { Flags[rec] = (byte)(4 | (fl & 3)); Seq[rec] = U.U16(b, o + 0x10); }
            int p = o + U.U16(b, o + 0x14), end = o + Math.Min(rs, U.I32(b, o + 0x18));
            while (p + 16 <= end)
            {
                uint ty = U.U32(b, p); if (ty == 0xFFFFFFFF) break;
                int len = U.I32(b, p + 4); if (len < 16 || p + len > end) break;
                bool res = b[p + 8] == 0; int nl = b[p + 9];
                if (res)
                {
                    int vl = U.I32(b, p + 0x10), v = p + U.U16(b, p + 0x14); if (v + vl > o + rs) break;
                    if (ty == 0x10 && vl >= 32) { Born[t] = U.Ft(b, v); Mod[t] = U.Ft(b, v + 8); Chg[t] = U.Ft(b, v + 16); Acc[t] = U.Ft(b, v + 24); }
                    else if (ty == 0x30 && vl >= 66)
                    {
                        byte sp = (byte)(b[v + 65] == 2 ? 1 : 2); // prefer the long name over 8.3
                        if (sp > ns[t])
                        {
                            ns[t] = sp; long pr = U.I64(b, v); Parent[t] = (int)Math.Min(pr & 0xFFFFFFFFFFFFL, int.MaxValue); PSeq[t] = (ushort)(pr >> 48 & 0xFFFF);
                            FnBorn[t] = U.Ft(b, v + 8); Name[t] = Encoding.Unicode.GetString(b, v + 66, b[v + 64] * 2);
                        }
                    }
                    else if (ty == 0x80)
                    {
                        if (nl == 0) Size[t] = vl;
                        else if (Encoding.Unicode.GetString(b, p + U.U16(b, p + 10), nl * 2) == "Zone.Identifier")
                        {
                            string z = Encoding.UTF8.GetString(b, v, vl); Match m = Regex.Match(z, @"HostUrl=(\S+)"); Match r = Regex.Match(z, @"ReferrerUrl=(\S+)"); Match id = Regex.Match(z, @"ZoneId=(\d)");
                            Zone[t] = m.Success ? m.Groups[1].Value : r.Success ? r.Groups[1].Value : id.Success ? "ZoneId=" + id.Groups[1].Value : "";
                        }
                    }
                }
                else if (ty == 0x80 && nl == 0 && U.I64(b, p + 0x10) == 0) Size[t] = U.I64(b, p + 0x30);
                p += len;
            }
        }
        public string DirPath(int r, int pseq, int d)
        {
            if (r == 5) return "";
            if (r < 0 || r >= Count || Name[r] == null || d > 64) return "\\$OrphanFiles";
            bool inuse = (Flags[r] & 1) != 0;
            if (Seq[r] != pseq && !(!inuse && Seq[r] == (ushort)(pseq + 1))) return "\\$OrphanFiles";
            string s; if (dirs.TryGetValue(r, out s)) return s;
            s = DirPath(Parent[r], PSeq[r], d + 1) + "\\" + Name[r]; dirs[r] = s; return s;
        }
        public string FullName(int i) { return DirPath(Parent[i], PSeq[i], 0) + "\\" + Name[i]; }
    }

    // ---------------------------------------------------------------- registry hive reader
    public class Hive
    {
        public readonly byte[] B; public readonly int Root; public readonly bool Dirty;
        public Hive(string path)
        {
            B = U.ReadAll(path);
            if (B.Length < 8192 || Encoding.ASCII.GetString(B, 0, 4) != "regf") throw new InvalidDataException("not a registry hive");
            Dirty = U.U32(B, 4) != U.U32(B, 8); Root = U.I32(B, 36);
        }
        int C(int cell) { int o = 4096 + cell + 4; if (cell < 0 || o + 4 > B.Length) throw new InvalidDataException(); return o; }
        string Tag(int o) { return Encoding.ASCII.GetString(B, o, 2); }
        public string KeyName(int k) { int o = C(k), n = U.U16(B, o + 72); return (U.U16(B, o + 2) & 0x20) != 0 ? Encoding.GetEncoding(28591).GetString(B, o + 76, n) : Encoding.Unicode.GetString(B, o + 76, n); }
        public long LastWrite(int k) { return U.Ft(B, C(k) + 4); }
        public List<int> SubKeys(int k)
        {
            List<int> r = new List<int>(); int o = C(k); if (Tag(o) != "nk") return r;
            int n = U.I32(B, o + 20), l = U.I32(B, o + 28); if (n > 0 && l != -1) List(l, r, 0); return r;
        }
        void List(int l, List<int> r, int d)
        {
            int o = C(l); string t = Tag(o); int n = U.U16(B, o + 2);
            if (t == "lf" || t == "lh") for (int i = 0; i < n; i++) r.Add(U.I32(B, o + 4 + i * 8));
            else if (t == "li") for (int i = 0; i < n; i++) r.Add(U.I32(B, o + 4 + i * 4));
            else if (t == "ri" && d < 4) for (int i = 0; i < n; i++) List(U.I32(B, o + 4 + i * 4), r, d + 1);
        }
        public int Find(string path) { return Find(Root, path); }
        public int Find(int k, string path)
        {
            foreach (string part in path.Split('\\'))
            {
                int hit = -1; foreach (int s in SubKeys(k)) if (KeyName(s).Equals(part, StringComparison.OrdinalIgnoreCase)) { hit = s; break; }
                if (hit < 0) return -1; k = hit;
            }
            return k;
        }
        public class V { public string Name; public int Type; public byte[] Data; 
            public string S { get {
                if (Data == null) return "";
                if (Type == 1 || Type == 2 || Type == 7) return Encoding.Unicode.GetString(Data, 0, Data.Length & ~1).TrimEnd('\0').Replace("\0", " ");
                if (Type == 4 && Data.Length >= 4) return U.U32(Data, 0).ToString(CultureInfo.InvariantCulture);
                return BitConverter.ToString(Data, 0, Math.Min(Data.Length, 64)); } } }
        public List<V> Values(int k)
        {
            List<V> r = new List<V>(); int o = C(k), n = U.I32(B, o + 36), l = U.I32(B, o + 40); if (n <= 0 || l == -1) return r;
            int lo = C(l);
            for (int i = 0; i < n; i++)
            {
                try
                {
                    int v = C(U.I32(B, lo + i * 4)); if (Tag(v) != "vk") continue;
                    int nl = U.U16(B, v + 2); uint dz = U.U32(B, v + 4); V x = new V(); x.Type = U.I32(B, v + 12);
                    x.Name = nl == 0 ? "(Default)" : (U.U16(B, v + 16) & 1) != 0 ? Encoding.GetEncoding(28591).GetString(B, v + 20, nl) : Encoding.Unicode.GetString(B, v + 20, nl);
                    if ((dz & 0x80000000) != 0) { x.Data = new byte[Math.Min(4, dz & 0x7fffffff)]; Buffer.BlockCopy(B, v + 8, x.Data, 0, x.Data.Length); }
                    else if (dz > 0)
                    {
                        if (dz > B.Length) continue;
                        x.Data = new byte[dz]; int d = C(U.I32(B, v + 8));
                        if (dz > 16344 && Tag(d) == "db")
                        {
                            int segs = U.U16(B, d + 2), sl = C(U.I32(B, d + 4)), done = 0;
                            for (int s = 0; s < segs && done < dz; s++) { int so = C(U.I32(B, sl + s * 4)); int z = Math.Min(16344, (int)dz - done); Buffer.BlockCopy(B, so, x.Data, done, z); done += z; }
                        }
                        else Buffer.BlockCopy(B, d, x.Data, 0, (int)dz);
                    }
                    r.Add(x);
                }
                catch (Exception) { }
            }
            return r;
        }
        public V Value(int k, string name) { foreach (V v in Values(k)) if (v.Name.Equals(name, StringComparison.OrdinalIgnoreCase)) return v; return null; }
    }

    // ---------------------------------------------------------------- prefetch reader (XP to Windows 11)
    public class Prefetch
    {
        public string Exe = "", FullPath = ""; public int RunCount, Version; public List<long> Runs = new List<long>();
        public Prefetch(string path)
        {
            byte[] b = U.ReadAll(path);
            if (b.Length > 8 && b[0] == 'M' && b[1] == 'A' && b[2] == 'M') b = Xpress(b, (b[3] & 0x80) != 0 ? 12 : 8, U.I32(b, 4));
            if (b.Length < 0x9c || Encoding.ASCII.GetString(b, 4, 4) != "SCCA") throw new InvalidDataException("not a prefetch file");
            Version = U.I32(b, 0); Exe = Encoding.Unicode.GetString(b, 0x10, 60); int z = Exe.IndexOf('\0'); if (z >= 0) Exe = Exe.Substring(0, z);
            int rt, n, rc;
            if (Version == 17) { rt = 0x78; n = 1; rc = 0x90; }
            else if (Version == 23) { rt = 0x80; n = 1; rc = 0x98; }
            else { rt = 0x80; n = 8; rc = Version >= 30 && U.I32(b, 0x54) != 0x130 ? 0xC8 : 0xD0; }
            for (int i = 0; i < n; i++) { long t = U.Ft(b, rt + i * 8); if (t > 0) Runs.Add(t); }
            RunCount = U.I32(b, rc);
            int so = U.I32(b, 0x64), sl = U.I32(b, 0x68);
            if (so > 0 && sl > 0 && so + sl <= b.Length)
                foreach (string s in Encoding.Unicode.GetString(b, so, sl).Split('\0')) if (s.EndsWith("\\" + Exe, StringComparison.OrdinalIgnoreCase) || (Exe.Length >= 29 && s.IndexOf("\\" + Exe, StringComparison.OrdinalIgnoreCase) >= 0)) { FullPath = s; break; }
            FullPath = Regex.Replace(FullPath, @"^\\(?:VOLUME\{[^}]*\}|DEVICE\\HARDDISKVOLUME\d+)", "", RegexOptions.IgnoreCase);
            if (FullPath.Length == 0) FullPath = Exe;
        }
        // LZ77+Huffman, MS-XCA 2.2
        static byte[] Xpress(byte[] a, int ip, int olen)
        {
            if (olen <= 0 || olen > 64 << 20) throw new InvalidDataException();
            byte[] o = new byte[olen]; int op = 0; byte[] lens = new byte[512]; ushort[] tab = new ushort[32768];
            while (op < olen)
            {
                if (ip + 260 > a.Length) throw new InvalidDataException();
                for (int i = 0; i < 256; i++) { lens[i * 2] = (byte)(a[ip + i] & 15); lens[i * 2 + 1] = (byte)(a[ip + i] >> 4); }
                ip += 256; int e = 0;
                for (int l = 1; l <= 15; l++) for (int s = 0; s < 512; s++) if (lens[s] == l) for (int k = 1 << (15 - l); k > 0 && e < 32768; k--) tab[e++] = (ushort)s;
                uint nx = (uint)U.U16(a, ip) << 16 | U.U16(a, ip + 2); ip += 4; int xb = 16; int be = Math.Min(olen, op + 65536);
                while (op < be)
                {
                    int s = tab[nx >> 17]; int l = lens[s]; nx <<= l; xb -= l;
                    if (xb < 0) { nx |= (uint)(ip + 1 < a.Length ? U.U16(a, ip) : 0) << -xb; ip += 2; xb += 16; }
                    if (s < 256) { o[op++] = (byte)s; continue; }
                    s -= 256; int ml = s & 15, ob = s >> 4;
                    if (ml == 15) { ml = a[ip++]; if (ml == 255) { ml = U.U16(a, ip); ip += 2; if (ml == 0) { ml = U.I32(a, ip); ip += 4; } ml -= 15; } ml += 15; }
                    ml += 3; int off = (ob == 0 ? 0 : (int)(nx >> (32 - ob))) + (1 << ob); nx <<= ob; xb -= ob;
                    if (xb < 0) { nx |= (uint)(ip + 1 < a.Length ? U.U16(a, ip) : 0) << -xb; ip += 2; xb += 16; }
                    if (off > op) throw new InvalidDataException();
                    for (; ml > 0 && op < olen; ml--, op++) o[op] = o[op - off];
                }
            }
            return o;
        }
    }

    // ---------------------------------------------------------------- results
    public class Row { public long T; public string Det, Source, Notes, User, Tags, Cat, Sev, File; public int Eid; public long Rec; }
    public class Stat { public string System, Severity, Detection, Category; public long Count; public string First, Last, Example; }
    public class Cover { public string System, Artifact, File, Status; public long Records, Hits, Errors; }
    public class Logon { public string System, User, LogonType, SourceIP, Workstation, Result; public long Count; public string First, Last; internal long F, L; }
    public class Rdp { public string System, Direction, Remote, User, Evidence; public long Count; public string First, Last; internal long F, L; }

    public class HostScan
    {
        public string System = "", RootDir = "", MftCsv = "", OutCsv = "", LogFile = "";
        public DateTime Start, End; public bool Strict = true, HashIt = false; public int Threads = 1, BruteForce = 20; public string DefaultTz = "Eastern Standard Time";
        public string[] Accounts = new string[0], BadHosts = new string[0], IocFiles = new string[0];
        public List<Sig> Sigs = new List<Sig>();
        public List<Cover> Coverage = new List<Cover>(); public List<Stat> Stats = new List<Stat>();
        public List<Logon> Logons = new List<Logon>(); public List<Rdp> Rdps = new List<Rdp>();
        public string TimeZoneName = "", TimeZoneSource = ""; public long RowsWritten;
        public Dictionary<string, List<string>> Files = new Dictionary<string, List<string>>();

        long t0, t1; readonly List<Row> rows = new List<Row>(); readonly object gate = new object(); Mft mft; Dictionary<string, string> sidNames = new Dictionary<string, string>();
        Matcher fileM; Matcher.State fileSt; Matcher iocM; Matcher.State iocSt; Matcher urlM; Matcher.State urlSt; Matcher psM; Matcher.State psSt; bool[] fileAny;
        readonly Dictionary<string, Logon> logons = new Dictionary<string, Logon>(); readonly Dictionary<string, Rdp> rdps = new Dictionary<string, Rdp>();
        class Fail { public int N; public long F, L; public HashSet<string> Users = new HashSet<string>(StringComparer.OrdinalIgnoreCase); }
        readonly Dictionary<string, Fail> fails = new Dictionary<string, Fail>(); readonly List<string[]> okLogons = new List<string[]>(); readonly List<long> okTimes = new List<long>();

        static readonly string[] Kinds = { "Event Logs", "MFT", "USN Journal", "Prefetch", "NTUSER", "UsrClass", "SYSTEM", "SOFTWARE", "Amcache", "Chrome History", "IE-Edge WebCache", "Firefox History", "LastActivityView", "PowerShell History", "Timezone File" };
        public void Log(string s) { lock (gate) { try { File.AppendAllText(LogFile, "[" + DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss") + "] " + System + " - " + s + "\r\n"); } catch (IOException) { } } }
        public void Cov(string art, string file, long rec, long hits, long err, string status) { lock (gate) Coverage.Add(new Cover { System = System, Artifact = art, File = file, Records = rec, Hits = hits, Errors = err, Status = status }); }
        public List<string> Get(string kind) { List<string> l; return Files.TryGetValue(kind, out l) ? l : new List<string>(); }
        string Rel(string p) { return p.StartsWith(RootDir, StringComparison.OrdinalIgnoreCase) ? p.Substring(RootDir.Length).TrimStart('\\', '/') : p; }

        public void Init()
        {
            t0 = Start.Ticks; t1 = End.Ticks; Accounts = (Accounts ?? new string[0]).Where(x => !string.IsNullOrEmpty(x)).ToArray(); BadHosts = (BadHosts ?? new string[0]).Where(x => !string.IsNullOrEmpty(x)).ToArray(); IocFiles = (IocFiles ?? new string[0]).Where(x => !string.IsNullOrEmpty(x)).ToArray();
            fileM = new Matcher(Sigs.Where(s => s.IsFile)); fileSt = fileM.NewState(); fileAny = fileM.Sigs.Select(s => !s.All).ToArray();
            List<Sig> ioc = new List<Sig>(); foreach (string f in IocFiles) ioc.Add(new Sig { Detection = f, Terms = new[] { f }, Mode = Strict && f.IndexOf('.') >= 0 ? 2 : 0 });
            iocM = new Matcher(ioc); iocSt = iocM.NewState();
            urlM = new Matcher(Sigs.Where(s => s.IsBrowser)); urlSt = urlM.NewState();
            psM = new Matcher(Sigs.Where(s => s.Terms.Length > 0 && s.FileNames.Any(f => f.IndexOf("PowerShell", StringComparison.OrdinalIgnoreCase) >= 0))); psSt = psM.NewState();
            foreach (string k in Kinds) Files[k] = new List<string>();
            Walk(RootDir, 0);
            foreach (string k in Kinds) if (Files[k].Count == 0 && k != "Timezone File" && k != "LastActivityView") Cov(k, "", 0, 0, 0, "NOT COLLECTED");
        }
        // one directory walk replaces the ~20 separate recursive searches. Includes hidden and system files.
        void Walk(string d, int depth)
        {
            if (depth > 60) return; string[] fs, ds;
            try { fs = Directory.GetFiles(d); ds = Directory.GetDirectories(d); } catch (Exception x) { Cov("Folder", Rel(d), 0, 0, 1, "ERROR: " + x.Message); return; }
            foreach (string f in fs)
            {
                string n = Path.GetFileName(f), u = n.ToUpperInvariant(), k = null;
                if (u.EndsWith(".EVTX")) k = "Event Logs";
                else if (u.EndsWith("$MFT")) k = "MFT";
                else if (u.EndsWith("$J")) k = "USN Journal";
                else if (u.EndsWith(".PF")) k = "Prefetch";
                else if (u.EndsWith("NTUSER.DAT")) k = "NTUSER";
                else if (u.EndsWith("USRCLASS.DAT")) k = "UsrClass";
                else if (u.EndsWith("AMCACHE.HVE")) k = "Amcache";
                else if (Hv(u, "SYSTEM") && Regf(f)) k = "SYSTEM";
                else if (Hv(u, "SOFTWARE") && Regf(f)) k = "SOFTWARE";
                else if (u == "HISTORY") k = "Chrome History";
                else if (u == "WEBCACHEV01.DAT") k = "IE-Edge WebCache";
                else if (u == "PLACES.SQLITE") k = "Firefox History";
                else if (u == "LASTACTIVITYVIEW.HTML") k = "LastActivityView";
                else if (u == "CONSOLEHOST_HISTORY.TXT") k = "PowerShell History";
                else if (u == "SYSTEM_DATE_TIME_TZ.TXT") k = "Timezone File";
                if (k == null) continue;
                try { if (new FileInfo(f).Length == 0) { Cov(k, Rel(f), 0, 0, 0, "EMPTY FILE"); continue; } } catch (Exception) { }
                Files[k].Add(f);
            }
            foreach (string s in ds)
            {
                try { if ((File.GetAttributes(s) & FileAttributes.ReparsePoint) != 0) continue; } catch (Exception) { continue; }
                if (Path.GetFileName(s).Equals("RegBack", StringComparison.OrdinalIgnoreCase)) continue;
                Walk(s, depth + 1);
            }
        }
        static bool Hv(string u, string n) { return u == n || u.EndsWith("_" + n) || u == n + ".HIVE" || u == n + ".HIV"; }
        static bool Regf(string f) { try { using (FileStream s = U.Open(f, 16)) { byte[] b = new byte[4]; return s.Read(b, 0, 4) == 4 && b[0] == 'r' && b[1] == 'e' && b[2] == 'g' && b[3] == 'f'; } } catch (Exception) { return false; } }

        bool In(long t) { return t >= t0 && t <= t1; }
        void Add(Row r) { lock (gate) rows.Add(r); }
        void Add(long t, string det, string src, string notes, string user, string tags, string cat, string sev) { Add(new Row { T = t, Det = det, Source = src, Notes = notes, User = user, Tags = tags, Cat = cat, Sev = sev }); }
        // used by the PowerShell side for shellbags
        public bool AddExternal(DateTime t, string det, string src, string notes, string user, string tags, string cat, string sev) { if (!In(t.Ticks)) return false; Add(t.Ticks, det, src, notes, user, tags, cat, sev); return true; }

        // ------------------------------------------------ event logs
        static readonly int[] secIds = { 4624, 4625 }; static readonly int[] lsmIds = { 21, 25 }; static readonly int[] rcmIds = { 1149 }; static readonly int[] cliIds = { 1024 };
        public void ScanEvents()
        {
            List<string> logs = Get("Event Logs").OrderByDescending(f => new FileInfo(f).Length).ToList();
            Parallel.ForEach(logs, new ParallelOptions { MaxDegreeOfParallelism = Math.Max(1, Threads) }, f =>
            {
                try { ScanLog(f); } catch (Exception x) { Cov("Event Logs", Rel(f), 0, 0, 1, "ERROR: " + x.Message); Log("ERROR " + Rel(f) + " " + x.Message); }
            });
            BruteForceRows();
        }
        void ScanLog(string f)
        {
            string fn = Path.GetFileName(f); List<Sig> sigs = Sigs.Where(s => s.AppliesToLog(fn)).ToList();
            bool sec = fn.IndexOf("Security", StringComparison.OrdinalIgnoreCase) >= 0 && fn.IndexOf("Microsoft-Windows", StringComparison.OrdinalIgnoreCase) < 0, lsm = fn.IndexOf("LocalSessionManager", StringComparison.OrdinalIgnoreCase) >= 0, rcm = fn.IndexOf("RemoteConnectionManager", StringComparison.OrdinalIgnoreCase) >= 0, cli = fn.IndexOf("TerminalServices-RDPClient", StringComparison.OrdinalIgnoreCase) >= 0;
            bool sys = fn.Equals("System.evtx", StringComparison.OrdinalIgnoreCase);
            if (sigs.Count == 0 && !sec && !lsm && !rcm && !cli && !sys) { Cov("Event Logs", Rel(f), 0, 0, 0, "NO SIGNATURE USES THIS LOG"); return; }
            Dictionary<int, List<int>> byId = new Dictionary<int, List<int>>(); List<int> anyId = new List<int>();
            for (int i = 0; i < sigs.Count; i++)
            {
                if (sigs[i].Ids.Length == 0) anyId.Add(i);
                foreach (int id in sigs[i].Ids.Distinct()) { List<int> l; if (!byId.TryGetValue(id, out l)) byId[id] = l = new List<int>(); l.Add(i); }
            }
            HashSet<int> extra = new HashSet<int>(); if (sec) extra.UnionWith(secIds); if (lsm) extra.UnionWith(lsmIds); if (rcm) extra.UnionWith(rcmIds); if (cli) extra.UnionWith(cliIds); if (sys) extra.Add(6013);
            Matcher m = new Matcher(sigs); Matcher.State st = m.NewState(); List<int> fieldTerms = new List<int>(); long hits = 0, first = long.MaxValue, last = 0; EvtxReader rd = new EvtxReader();
            rd.Read(f, id => anyId.Count > 0 || byId.ContainsKey(id) || extra.Contains(id), e =>
            {
                if (e.Id == 6013 && sys) HostTz6013(e);
                if (e.Time < first) first = e.Time; if (e.Time > last) last = e.Time;
                if (!In(e.Time)) return;
                if (sec && (e.Id == 4624 || e.Id == 4625)) OnLogon(e);
                else if (lsm && (e.Id == 21 || e.Id == 25)) OnRdp("Inbound", Clean(e.Get("Address")), e.Get("User"), e.Time, "LocalSessionManager " + e.Id);
                else if (rcm && e.Id == 1149) OnRdp("Inbound", Clean(e.Get("Param3")), Join(e.Get("Param2"), e.Get("Param1")), e.Time, "RemoteConnectionManager 1149");
                else if (cli && e.Id == 1024) OnRdp("Outbound", e.Get("Value"), UserOf(e), e.Time, "RDPClient 1024");
                List<int> cand; byId.TryGetValue(e.Id, out cand); bool scanned = false; string notes = null;
                for (int pass = 0; pass < 2; pass++)
                {
                    List<int> list = pass == 0 ? cand : anyId; if (list == null) continue;
                    foreach (int i in list)
                    {
                        Sig s = sigs[i];
                        if (s.Provider.Length > 0 && !s.Provider.Equals(e.Provider, StringComparison.OrdinalIgnoreCase) && !s.Provider.Equals(e.Source2, StringComparison.OrdinalIgnoreCase)) continue;
                        if (s.Fields.Count > 0 && !FieldsOk(s, e)) continue;
                        string terms = "";
                        if (m.HasTerms(i))
                        {
                            if (!scanned) { scanned = true; m.Scan(e.ValueText(), st); fieldTerms.Clear(); int id; foreach (string n in e.Names) if (m.IsTerm(n, out id)) fieldTerms.Add(id); }
                            terms = m.Eval(i, st, fieldTerms); if (terms == null) continue;
                        }
                        if (notes == null) { notes = e.Notes(); if (notes.IndexOf("Advanced Threat Protection", StringComparison.OrdinalIgnoreCase) >= 0) return; }
                        hits++;
                        Add(new Row { T = e.Time, Det = s.Detection.Trim() + (terms.Length > 0 ? " - " + terms : ""), Source = fn, File = f, Notes = notes, User = UserOf(e), Tags = s.Tags, Cat = s.Category, Sev = s.Severity, Eid = e.Id, Rec = e.Rec });
                    }
                }
            });
            string span = last > 0 ? U.Iso(first) + " to " + U.Iso(last) : "";
            string note = rd.Records == 0 ? "NO RECORDS" : last > 0 && first > t0 ? "OK - relevant events only start " + U.Iso(first) + " (log may have rolled or been cleared)" : "OK " + span;
            Cov("Event Logs", Rel(f), rd.Records, hits, rd.Errors + rd.BadChunks, note);
        }
        static bool FieldsOk(Sig s, Evt e)
        {
            foreach (KeyValuePair<string, string[]> kv in s.Fields)
            {
                string v = e.Get(kv.Key); bool ok = false;
                foreach (string w in kv.Value)
                {
                    if (w.IndexOf('*') >= 0) ok = Regex.IsMatch(v, "^" + Regex.Escape(w).Replace("\\*", "(?s:.*)") + "$", RegexOptions.IgnoreCase); else ok = v.Equals(w, StringComparison.OrdinalIgnoreCase);
                    if (ok) break;
                }
                if (!ok) return false;
            }
            return true;
        }
        static string Clean(string ip) { ip = (ip ?? "").Trim(); if (ip.StartsWith("::ffff:", StringComparison.OrdinalIgnoreCase)) ip = ip.Substring(7); return ip == "-" ? "" : ip; }
        static string Join(string d, string u) { return string.IsNullOrEmpty(d) || d == "-" ? u : d + "\\" + u; }
        static string UserOf(Evt e)
        {
            string u;
            if (e.Id == 4624 || e.Id == 4625 || e.Id == 4648) { u = e.Get("TargetUserName"); if (u.Length > 0) return Join(e.Get("TargetDomainName"), u); }
            u = e.Get("SubjectUserName"); if (u.Length > 1) return Join(e.Get("SubjectDomainName"), u);
            foreach (string k in new[] { "User", "UserName", "TargetUserName", "Param1" }) { if (k == "Param1" && e.Id != 1149) continue; u = e.Get(k); if (u.Length > 1) return u; }
            return e.Sid;
        }
        void OnLogon(Evt e)
        {
            string u = e.Get("TargetUserName"), ty = e.Get("LogonType"), ip = Clean(e.Get("IpAddress")), ws = e.Get("WorkstationName"); if (ws == "-") ws = "";
            bool ok = e.Id == 4624;
            if (ok && (u.EndsWith("$", StringComparison.Ordinal) || ty == "0" || ty == "5" || u.Equals("SYSTEM", StringComparison.OrdinalIgnoreCase) || u.StartsWith("DWM-", StringComparison.Ordinal) || u.StartsWith("UMFD-", StringComparison.Ordinal))) return;
            u = Join(e.Get("TargetDomainName"), u);
            lock (gate)
            {
                string k = u.ToUpperInvariant() + "|" + ty + "|" + ip + "|" + ws.ToUpperInvariant() + "|" + ok; Logon l;
                if (!logons.TryGetValue(k, out l)) logons[k] = l = new Logon { System = System, User = u, LogonType = ty, SourceIP = ip, Workstation = ws, Result = ok ? "Success" : "Failed", F = e.Time, L = e.Time };
                l.Count++; if (e.Time < l.F) l.F = e.Time; if (e.Time > l.L) l.L = e.Time;
                string who = ip.Length > 0 ? ip : ws;
                if (!ok && who.Length > 0)
                {
                    string fk = who + "|" + e.Time / TimeSpan.TicksPerHour; Fail x; if (!fails.TryGetValue(fk, out x)) fails[fk] = x = new Fail { F = e.Time, L = e.Time };
                    x.N++; x.Users.Add(u); if (e.Time < x.F) x.F = e.Time; if (e.Time > x.L) x.L = e.Time;
                }
                if (ok && who.Length > 0 && okTimes.Count < 2000000) { okLogons.Add(new[] { who, u, ty }); okTimes.Add(e.Time); }
            }
            if (ok && ty == "10") OnRdp("Inbound", ip, u, e.Time, "Security 4624 type 10");
        }
        void OnRdp(string dir, string remote, string user, long t, string ev)
        {
            if (string.IsNullOrEmpty(remote) || remote.Equals("LOCAL", StringComparison.OrdinalIgnoreCase)) return;
            string k = dir + "|" + remote.ToUpperInvariant() + "|" + user.ToUpperInvariant() + "|" + ev;
            lock (gate) { Rdp r; if (!rdps.TryGetValue(k, out r)) rdps[k] = r = new Rdp { System = System, Direction = dir, Remote = remote, User = user, Evidence = ev, F = t, L = t }; r.Count++; if (t < r.F) r.F = t; if (t > r.L) r.L = t; }
        }
        void BruteForceRows()
        {
            Dictionary<string, long> bad = new Dictionary<string, long>();
            foreach (KeyValuePair<string, Fail> kv in fails)
            {
                if (kv.Value.N < BruteForce) continue; string who = kv.Key.Split('|')[0]; Fail x = kv.Value; long b; if (!bad.TryGetValue(who, out b) || x.F < b) bad[who] = x.F;
                Add(x.F, "POSSIBLE BRUTE FORCE / PASSWORD SPRAY - " + who, "Security 4625 (aggregated)", x.N + " failed logons from " + who + " against " + x.Users.Count + " account(s) between " + U.Iso(x.F) + " and " + U.Iso(x.L) + "\r\nAccounts: " + string.Join(", ", x.Users.Take(50)), x.Users.Count == 1 ? x.Users.First() : "", "Credential Theft,Brute Force", "Credential Theft", "High");
            }
            HashSet<string> done = new HashSet<string>();
            int[] idx = Enumerable.Range(0, okTimes.Count).OrderBy(i => okTimes[i]).ToArray();
            foreach (int i in idx)
            {
                long b; string[] o = okLogons[i]; if (!bad.TryGetValue(o[0], out b) || okTimes[i] < b || !done.Add(o[0] + "|" + o[1].ToUpperInvariant())) continue;
                Add(okTimes[i], "SUCCESSFUL LOGON AFTER BRUTE FORCE - " + o[0], "Security 4624 (correlated)", o[1] + " logged on (type " + o[2] + ") from " + o[0] + ", which had " + BruteForce + "+ failed logons in an hour starting " + U.Iso(b), o[1], "Credential Theft,Initial Access,Brute Force", "Initial Access", "Critical");
            }
            HashSet<string> acc = new HashSet<string>(Accounts, StringComparer.OrdinalIgnoreCase), hosts = new HashSet<string>(BadHosts, StringComparer.OrdinalIgnoreCase);
            foreach (Logon l in logons.Values)
            {
                string bare = l.User.Substring(l.User.LastIndexOf('\\') + 1); bool a = acc.Contains(bare) || acc.Contains(l.User), h = hosts.Contains(l.SourceIP) || hosts.Contains(l.Workstation);
                if (!a && !h) continue;
                Add(l.F, (h ? "Known Compromised Host - " : "Known Compromised Account - ") + (l.Result == "Success" ? "Logon" : "Failed Logon") + " type " + l.LogonType, "Security 4624/4625 (aggregated)", l.Count + " " + l.Result.ToLowerInvariant() + " logon(s) by " + l.User + " from " + (l.SourceIP.Length > 0 ? l.SourceIP : "local") + " " + l.Workstation + "\r\nFirst: " + U.Iso(l.F) + "  Last: " + U.Iso(l.L), l.User, h ? "Compromised Systems,C2,Malware Domains" : "Compromised Accounts", "Lateral Movement", h && l.Result == "Success" ? "High" : "Medium");
            }
        }

        // ------------------------------------------------ host time zone
        TimeZoneInfo tz;
        void SetTz(string name, string src)
        {
            if (tz != null || string.IsNullOrEmpty(name)) return;
            try { TimeZoneInfo z = TimeZoneInfo.FindSystemTimeZoneById(name.Trim()); lock (gate) if (tz == null) { tz = z; TimeZoneName = name.Trim(); TimeZoneSource = src; } } catch (Exception) { }
        }
        void HostTz6013(Evt e)
        {
            if (tz != null) return;
            foreach (string v in e.Values) { Match m = Regex.Match(v, @"^-?\d+\s+(.+)$"); if (m.Success) SetTz(m.Groups[1].Value, "System.evtx 6013"); }
        }
        public void FinishTz()
        {
            foreach (string f in Get("Timezone File")) { if (tz != null) break; try { string s = File.ReadAllText(f); foreach (TimeZoneInfo z in TimeZoneInfo.GetSystemTimeZones()) if (s.IndexOf(z.Id, StringComparison.OrdinalIgnoreCase) >= 0 && z.Id.Length > 4) { SetTz(z.Id, "system_date_time_tz.txt"); break; } if (tz == null) { Match q = Regex.Match(s, @"[A-Z][A-Za-z. ]*? Standard Time"); if (q.Success) SetTz(q.Value, "system_date_time_tz.txt"); } } catch (Exception) { } }
            SetTz(DefaultTz, "DEFAULT (not found in evidence)"); if (tz == null) { tz = TimeZoneInfo.Utc; TimeZoneName = "UTC"; TimeZoneSource = "DEFAULT"; }
            Log("Host time zone: " + TimeZoneName + " from " + TimeZoneSource);
        }
        DateTime Local(long t) { return TimeZoneInfo.ConvertTimeFromUtc(new DateTime(t, DateTimeKind.Utc), tz); }

        // ------------------------------------------------ file system
        string IocHit(string path) { if (iocM.Sigs.Count == 0) return null; iocM.Scan(path, iocSt); string r = null; for (int i = 0; i < iocM.Sigs.Count; i++) if (iocM.Eval(i, iocSt, null) != null) r = r == null ? iocM.Sigs[i].Detection : r + ", " + iocM.Sigs[i].Detection; return r; }
        static readonly string[] archives = { ".7z", ".zip", ".rar", ".tar", ".tar.gz", ".tgz" }; static readonly string[] bins = { ".bat", ".elf", ".com", ".exe", ".vbs", ".vbe", ".dll", ".ps1", ".cmd", ".js", ".hta", ".msi", ".scr" }; static readonly string[] docs = { ".pdf", ".doc", ".xls", ".ppt", ".jpg", ".tif", ".csv", ".pst" };
        static readonly string[] noise = { @"\AppData\Local\Google\Chrome\User Data", @"\AppData\Local\Microsoft\Edge\User Data", @"\AppData\Local\Mozilla\Firefox\Profiles\", @"\INetCache\", @"\Temporary Internet Files\", @"\Code Cache\" };
        static bool Has(string s, string x) { return s.IndexOf(x, StringComparison.OrdinalIgnoreCase) >= 0; }
        static bool Ends(string s, string[] e) { foreach (string x in e) if (s.EndsWith(x, StringComparison.OrdinalIgnoreCase)) return true; return false; }
        static readonly Regex rxEnc = new Regex(@"\.(?:docx?|xlsx?|pptx?|pdf|jpe?g|png|csv|txt|mdb|accdb|pst|vhdx?|vmdk|bak|sql|mdf|ldf|dwg|zip)\.([A-Za-z0-9_\-]{2,20})$", RegexOptions.IgnoreCase | RegexOptions.Compiled);
        static readonly HashSet<string> okExt = new HashSet<string>("lnk url tmp bak old gz xz 7z zip rar xml json txt html htm js css md map sig asc manifest partial crdownload download part log config ini mui dll exe pf cat lock swp sha1 sha256 md5 pdf csv docx xlsx png jpg".Split(' '), StringComparer.OrdinalIgnoreCase);

        public void ScanMft()
        {
            foreach (string f in Get("MFT"))
            {
                try { OneMft(f); } catch (Exception x) { Cov("MFT", Rel(f), 0, 0, 1, "ERROR: " + x.Message); Log("ERROR MFT " + x.Message); }
            }
        }
        // created time ends on a whole second and is over a day older than the $FILE_NAME copy, which tools rarely change
        static bool Stomped(Mft m, int i) { return m.Born[i] > 0 && m.Born[i] % 10000000 == 0 && m.FnBorn[i] - m.Born[i] > TimeSpan.TicksPerDay; }
        void OneMft(string f)
        {
            Mft m = new Mft(f); if (mft == null || m.Count > mft.Count) mft = m; string src = Rel(f); int before = rows.Count;
            List<int> sel = new List<int>(); Dictionary<int, long> when = new Dictionary<int, long>();
            for (int i = 0; i < m.Count; i++)
            {
                if ((m.Flags[i] & 4) == 0 || m.Name[i] == null) continue;
                if (In(m.Born[i])) { sel.Add(i); when[i] = Stomped(m, i) && In(m.FnBorn[i]) ? m.FnBorn[i] : m.Born[i]; } else if (In(m.FnBorn[i])) { sel.Add(i); when[i] = m.FnBorn[i]; } // second case: $SI backdated or preserved
            }
            sel.Sort((a, b) => { int c = when[b].CompareTo(when[a]); return c != 0 ? c : a.CompareTo(b); });
            string csv = MftCsv; if (File.Exists(csv)) csv = Path.Combine(Path.GetDirectoryName(csv), Path.GetFileNameWithoutExtension(csv) + "_" + Get("MFT").IndexOf(f) + ".csv");
            Dictionary<string, List<int>> staging = new Dictionary<string, List<int>>(); List<int> iocs = new List<int>(); string[] path = new string[sel.Count]; bool[] iocFlag = new bool[sel.Count];
            using (StreamWriter w = new StreamWriter(csv, false, new UTF8Encoding(true), 1 << 20))
            {
                w.WriteLine("\"FullName\",\"Name\",\"BornTime\",\"ModifiedTime\",\"AccessedTime\",\"RecordChangedTime\",\"FileNameBornTime\",\"Size\",\"Deleted\",\"Directory\",\"DownloadedFrom\"");
                for (int k = 0; k < sel.Count; k++)
                {
                    int i = sel[k]; string p = path[k] = m.FullName(i), n = m.Name[i], z; m.Zone.TryGetValue(i, out z); bool del = (m.Flags[i] & 1) == 0, dir = (m.Flags[i] & 2) != 0; long t = when[i];
                    w.Write(U.Csv(p)); w.Write(','); w.Write(U.Csv(n)); w.Write(','); w.Write(U.Iso(m.Born[i])); w.Write(','); w.Write(U.Iso(m.Mod[i])); w.Write(','); w.Write(U.Iso(m.Acc[i])); w.Write(','); w.Write(U.Iso(m.Chg[i])); w.Write(','); w.Write(U.Iso(m.FnBorn[i])); w.Write(','); w.Write(m.Size[i]); w.Write(del ? ",Yes," : ",No,"); w.Write(dir ? "Yes," : "No,"); w.WriteLine(U.Csv(z));
                    string user = U.UserFromPath(p + "\\"); if (!Has(p, "\\Users\\") && !Has(p, "\\Documents and Settings\\")) user = "NA";
                    string notes = null; Func<string> N = () => { if (notes == null) notes = p + (del ? "\r\nDELETED (record still in MFT)" : "") + (m.Size[i] > 0 ? "\r\nSize: " + m.Size[i] : "") + (string.IsNullOrEmpty(z) ? "" : "\r\nDownloaded from: " + z) + (t != m.Born[i] ? "\r\n$SI created " + U.Iso(m.Born[i]) + ", $FN created " + U.Iso(m.FnBorn[i]) : ""); return notes; };
                    // signatures
                    fileM.Scan(p, fileSt);
                    for (int s = 0; s < fileM.Sigs.Count; s++) { Sig g = fileM.Sigs[s]; if (g.Terms.Length == 0) continue; string r = fileM.Eval(s, fileSt, null); if (r != null) Add(t, g.Detection.Trim() + (r.Length > 0 ? " - " + r : ""), src, N(), user, g.Tags, g.Category, g.Severity); }
                    string ioc = IocHit(n); if (ioc == null && !Strict) ioc = IocHit(p);
                    if (ioc != null) { iocFlag[k] = true; iocs.Add(k); Add(t, "Compromised File IOC - " + ioc, src, N(), user, "Known Files", "Execution", "High"); }
                    if (dir) continue;
                    if (Ends(n, archives)) Add(t, "POSSIBLE STAGING/EXFIL - Archive File Created", src, N(), user, "Informational,Collection,Archive", "Collection", "Low");
                    if (n.EndsWith(".json", StringComparison.OrdinalIgnoreCase) && Regex.IsMatch(n, @"_(?:ous|users|computers|domains|gpos|groups|containers)\.json$", RegexOptions.IgnoreCase) || Regex.IsMatch(n, @"_BloodHound\.zip$", RegexOptions.IgnoreCase)) Add(t, "POSSIBLE BLOODHOUND OUTPUT DETECTED", src, N(), user, "Collection,Bloodhound", "Collection", "High");
                    bool isBin = Ends(n, bins);
                    if (user != "NA" && Accounts.Length > 0)
                        foreach (string a in Accounts) if (user.StartsWith(a, StringComparison.OrdinalIgnoreCase))
                            {
                                bool skip = n.EndsWith(".etl", StringComparison.OrdinalIgnoreCase); foreach (string x in noise) if (Has(p, x)) { skip = true; break; }
                                if (!skip) Add(t, isBin ? "BINARY DROPPED in Compromised User Profile" : "Compromised Account Profile File Activity", src, N(), user, isBin ? "Dropped to Disk" : "Informational", isBin ? "Execution" : "Informational", isBin ? "Medium" : "Info"); break;
                            }
                    if (isBin && Stomped(m, i) && !Has(p, "\\WinSxS\\") && !Has(p, "\\SoftwareDistribution\\") && !Has(p, "\\servicing\\") && !Has(p, "\\assembly\\") && !Has(p, "\\Installer\\")) Add(t, "POSSIBLE TIMESTOMPED BINARY", src, N(), user, "Defense Evasion,Timestomp", "Defense Evasion", "Low");
                    int dot = n.LastIndexOf('.'); if (dot > 0 && Array.IndexOf(docs, (n.Length - dot > 4 ? n.Substring(dot, 4) : n.Substring(dot)).ToLowerInvariant()) >= 0 && !Has(p, "\\AppData\\")) { string h = new DateTime(t).ToString("yyyyMMddHH"); List<int> l; if (!staging.TryGetValue(h, out l)) staging[h] = l = new List<int>(); l.Add(k); }
                }
            }
            // files created within a minute of an IOC file
            HashSet<int> near = new HashSet<int>(); long min = TimeSpan.TicksPerMinute;
            foreach (int k in iocs)
            {
                long t = when[sel[k]]; int a = k; while (a > 0 && when[sel[a - 1]] - t <= min) a--;
                for (int n = 0; a < sel.Count && t - when[sel[a]] <= min && n < 500; a++, n++) if (!iocFlag[a] && near.Add(a)) Add(when[sel[a]], "Interesting File Activity - File Create Near Time of known IOC", src, path[a] + "\r\nWithin 1 minute of: " + path[k], "NA", "Informational", "Informational", "Info");
            }
            foreach (KeyValuePair<string, List<int>> kv in staging)
            {
                if (kv.Value.Count < 100) continue; List<int> l = kv.Value;
                string top = string.Join("\r\n", l.GroupBy(k => path[k].Substring(0, Math.Max(0, path[k].LastIndexOf('\\')))).OrderByDescending(g => g.Count()).Take(10).Select(g => g.Count() + "  " + g.Key));
                Add(l.Min(k => when[sel[k]]), "POSSIBLE STAGING AREA OBSERVED [" + l.Count + " Files Detected]", src, "Documents created within one hour. Busiest folders:\r\n" + top + "\r\nSample files:\r\n" + string.Join("\r\n", l.Take(40).Select(k => path[k])), "NA", "Staging,Exfiltration,Data Access", "Impact", "Medium");
            }
            // ransomware style double extensions (report.xlsx.lockbit), by last record change
            Dictionary<string, List<int>> enc = new Dictionary<string, List<int>>(StringComparer.OrdinalIgnoreCase);
            for (int i = 0; i < m.Count; i++)
            {
                if (m.Name[i] == null || !In(m.Chg[i])) continue; Match x = rxEnc.Match(m.Name[i]); if (!x.Success || okExt.Contains(x.Groups[1].Value)) continue;
                List<int> l; if (!enc.TryGetValue(x.Groups[1].Value, out l)) enc[x.Groups[1].Value] = l = new List<int>(); l.Add(i);
            }
            foreach (KeyValuePair<string, List<int>> kv in enc) if (kv.Value.Count >= 100) Add(kv.Value.Min(i => m.Chg[i]), "POSSIBLE RANSOMWARE ENCRYPTION - " + kv.Value.Count + " files renamed to ." + kv.Key, src, "First: " + U.Iso(kv.Value.Min(i => m.Chg[i])) + "\r\nLast: " + U.Iso(kv.Value.Max(i => m.Chg[i])) + "\r\nSample files:\r\n" + string.Join("\r\n", kv.Value.Take(20).Select(i => m.FullName(i))), "NA", "Impact,Ransomware", "Impact", "Critical");
            int live = 0; for (int i = 0; i < m.Count; i++) if ((m.Flags[i] & 4) != 0) live++;
            Cov("MFT", src, live, rows.Count - before, m.BadRecords, "OK - " + sel.Count + " files created in window"); Log("MFT " + src + ": " + live + " records, " + sel.Count + " in window");
        }

        // $UsnJrnl:$J - finds files that were deleted or renamed and are gone from the MFT
        public void ScanUsn()
        {
            foreach (string f in Get("USN Journal"))
            {
                long n = 0, hit = 0, first = long.MaxValue, last = 0;
                try
                {
                    byte[] b = new byte[1 << 22]; int have = 0; HashSet<string> seen = new HashSet<string>();
                    using (FileStream s = U.Open(f, 1 << 20))
                    {
                        while (true)
                        {
                            int r = s.Read(b, have, b.Length - have); have += r; int p = 0; bool eof = r == 0;
                            while (p + 64 <= have)
                            {
                                int len = U.I32(b, p); if (len == 0) { p += 8; continue; }
                                int maj = U.U16(b, p + 4); if (len < 60 || len > 65536 || (len & 7) != 0 || (maj != 2 && maj != 3)) { p += 8; continue; }
                                if (p + len > have) break;
                                int x = maj == 3 ? 16 : 0; long fr = U.I64(b, p + 8), pr = U.I64(b, p + 16 + x / 2), t = U.Ft(b, p + 32 + x); uint why = U.U32(b, p + 40 + x); int nl = U.U16(b, p + 56 + x), no = U.U16(b, p + 58 + x);
                                n++; if (t > 0 && t < first) first = t; if (t > last) last = t;
                                if (In(t) && no + nl <= len && (why & 0x80000000) != 0 && (why & 0x2300) != 0)
                                {
                                    string name = Encoding.Unicode.GetString(b, p + no, nl); long fi = fr & 0xFFFFFFFFFFFFL; int fs = (int)(fr >> 48 & 0xFFFF), pi = (int)Math.Min(pr & 0xFFFFFFFFFFFFL, int.MaxValue), ps = (int)(pr >> 48 & 0xFFFF);
                                    bool del = (why & 0x200) != 0, ren = (why & 0x2000) != 0, gone = mft == null || fi >= mft.Count || mft.Seq[fi] != fs;
                                    if (del || ren || gone)
                                    {
                                        string path = (mft != null ? mft.DirPath(pi, ps, 0) : "\\?") + "\\" + name, act = del ? "Deleted" : ren ? "Renamed" : "Created"; List<string[]> ds = new List<string[]>();
                                        string ioc = IocHit(name); if (ioc != null) ds.Add(new[] { "Compromised File IOC - " + ioc, "Known Files", "Execution", "High" });
                                        fileM.Scan(path, fileSt); for (int g = 0; g < fileM.Sigs.Count; g++) if (fileM.Sigs[g].Terms.Length > 0) { string m = fileM.Eval(g, fileSt, null); if (m != null) ds.Add(new[] { fileM.Sigs[g].Detection.Trim() + (m.Length > 0 ? " - " + m : ""), fileM.Sigs[g].Tags, fileM.Sigs[g].Category, fileM.Sigs[g].Severity }); }
                                        if (ds.Count == 0 && Ends(name, archives)) ds.Add(new[] { "POSSIBLE STAGING/EXFIL - Archive File", "Informational,Collection,Archive", "Collection", "Low" });
                                        foreach (string[] d in ds) if (seen.Add(d[0] + act + path + t / 10000000)) { hit++; string u = Has(path, "\\Users\\") ? U.UserFromPath(path + "\\") : "NA"; Add(t, d[0] + " (USN: " + act + ")", "$UsnJrnl:$J", path + "\r\nUSN reason: 0x" + why.ToString("x"), u, d[1], d[2], d[3]); }
                                    }
                                }
                                p += len;
                            }
                            if (eof) break; if (p > have) p = have; Buffer.BlockCopy(b, p, b, 0, have - p); have -= p;
                        }
                    }
                    Cov("USN Journal", Rel(f), n, hit, 0, n == 0 ? "NO RECORDS" : "OK " + U.Iso(first) + " to " + U.Iso(last));
                }
                catch (Exception x) { Cov("USN Journal", Rel(f), n, hit, 1, "ERROR: " + x.Message); }
            }
        }

        // ------------------------------------------------ program execution artifacts
        // always = report known tools even outside the window (ShimCache, which has no run time, so capped at Medium).
        // Emits the normal informational row, plus a signature/IOC row if the path is a known tool.
        void Exec(long t, string label, string src, string path, string extra, string user, bool always)
        {
            string notes = path + (string.IsNullOrEmpty(extra) ? "" : "\r\n" + extra); bool win = In(t); if (!win && !always) return; bool any = false;
            string ioc = IocHit(path); if (ioc != null) { any = true; Add(t, "Compromised File IOC - " + ioc + " (" + label + ")", src, notes, user, "Known Files,Program Execution", "Execution", always ? "Medium" : "High"); }
            fileM.Scan(path, fileSt);
            for (int s = 0; s < fileM.Sigs.Count; s++) { if (!fileAny[s] || fileM.Sigs[s].Terms.Length == 0) continue; string r = fileM.Eval(s, fileSt, null); if (r != null) { any = true; Sig g = fileM.Sigs[s]; Add(t, g.Detection.Trim() + " - " + r + " (" + label + ")", src, notes, user, g.Tags, g.Category, always && SevRank(g.Severity) > 3 ? "Medium" : g.Severity); } }
            if (win && !any && !always) Add(t, label, src, notes, user, "Informational,Program Execution", "Execution", "Info");
        }
        public void ScanPrefetch()
        {
            long ok = 0, bad = 0; int before = rows.Count; string err = "";
            foreach (string f in Get("Prefetch"))
            {
                try { Prefetch p = new Prefetch(f); ok++; foreach (long t in p.Runs) Exec(t, "PREFETCH / PROGRAM RUN", Path.GetFileName(f), p.FullPath, "Run count: " + p.RunCount, U.UserFromPath(p.FullPath + "\\") == "" || !Has(p.FullPath, "\\Users\\") ? "NA" : U.UserFromPath(p.FullPath + "\\"), false); }
                catch (Exception x) { bad++; err = " Last error: " + x.Message; }
            }
            if (ok + bad > 0) Cov("Prefetch", ok + bad + " files", ok, rows.Count - before, bad, bad == 0 ? "OK" : "PARTIAL -" + err);
        }

        // ------------------------------------------------ registry
        static readonly string[] badPath = { "\\users\\", "\\programdata\\", "\\temp\\", "\\perflogs\\", "powershell", "%comspec%", "cmd.exe", "cmd /c", "\\admin$", "mshta", "rundll32", "\\\\127.0.0.1", "psexesvc" };
        static bool Sus(string s) { foreach (string x in badPath) if (Has(s, x)) return true; return false; }
        static readonly Dictionary<string, string> guids = new Dictionary<string, string> { { "{6D809377-6AF0-444B-8957-A3773F02200E}", "C:\\Program Files" }, { "{7C5A40EF-A0FB-4BFC-874A-C0F2E0B9FA8E}", "C:\\Program Files (x86)" }, { "{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}", "C:\\Windows\\System32" }, { "{D65231B0-B2F1-4857-A4CE-A8E7C6EA7D27}", "C:\\Windows\\SysWOW64" }, { "{F38BF404-1D43-42F2-9305-67DE0B28FC23}", "C:\\Windows" } };
        static string Rot13(string s) { char[] a = s.ToCharArray(); for (int i = 0; i < a.Length; i++) { char x = a[i]; if (x >= 'a' && x <= 'z') a[i] = (char)((x - 'a' + 13) % 26 + 'a'); else if (x >= 'A' && x <= 'Z') a[i] = (char)((x - 'A' + 13) % 26 + 'A'); } return new string(a); }
        void Hives(string kind, Action<Hive, string> go)
        {
            foreach (string f in Get(kind))
            {
                int before = rows.Count;
                try { Hive h = new Hive(f); go(h, f); Cov(kind, Rel(f), 1, rows.Count - before, 0, h.Dirty ? "OK - hive was not cleanly closed, newest changes may only be in its .LOG files" : "OK"); }
                catch (Exception x) { Cov(kind, Rel(f), 0, 0, 1, "ERROR: " + x.Message); }
            }
        }
        void RunKeys(Hive h, string[] keys, string src, string user)
        {
            foreach (string k in keys)
            {
                int n = h.Find(k); if (n < 0) continue; long t = h.LastWrite(n); if (!In(t)) continue;
                foreach (Hive.V v in h.Values(n)) Add(t, "AUTORUN KEY MODIFIED" + (Sus(v.S) ? " - Suspicious Path" : ""), src, k + "\\" + v.Name + "\r\n" + v.S + "\r\nTime is when the key last changed; any value in it may be the new one", user, "Persistence,Registry", "Persistence", Sus(v.S) ? "Medium" : "Low");
            }
        }
        public void ScanSystemHives()
        {
            Hives("SOFTWARE", (h, f) =>
            {
                int p = h.Find("Microsoft\\Windows NT\\CurrentVersion\\ProfileList");
                if (p >= 0) foreach (int s in h.SubKeys(p)) { Hive.V v = h.Value(s, "ProfileImagePath"); if (v != null) { string q = v.S; sidNames[h.KeyName(s)] = q.Substring(q.LastIndexOf('\\') + 1); } }
                RunKeys(h, new[] { "Microsoft\\Windows\\CurrentVersion\\Run", "Microsoft\\Windows\\CurrentVersion\\RunOnce", "Wow6432Node\\Microsoft\\Windows\\CurrentVersion\\Run", "Wow6432Node\\Microsoft\\Windows\\CurrentVersion\\RunOnce" }, "SOFTWARE", "NA");
            });
            Hives("SYSTEM", (h, f) =>
            {
                string cs = "ControlSet001"; int sel = h.Find("Select"); if (sel >= 0) { Hive.V c = h.Value(sel, "Current"); if (c != null && c.Data != null && c.Data.Length >= 4) cs = "ControlSet" + U.I32(c.Data, 0).ToString("000"); }
                int z = h.Find(cs + "\\Control\\TimeZoneInformation"); if (z >= 0) { Hive.V v = h.Value(z, "TimeZoneKeyName"); if (v != null) { string s = v.S; int sp = s.IndexOf("  ", StringComparison.Ordinal); if (sp > 0) s = s.Substring(0, sp); int e = s.IndexOf(" Time", StringComparison.Ordinal); if (e > 0) s = s.Substring(0, e + 5); SetTz(s, "SYSTEM hive"); } }
                int sv = h.Find(cs + "\\Services");
                if (sv >= 0) foreach (int k in h.SubKeys(sv))
                    {
                        long t = h.LastWrite(k); if (!In(t)) continue; Hive.V ip = h.Value(k, "ImagePath"); if (ip == null) continue; string name = h.KeyName(k), ioc = IocHit(ip.S + "\n" + name);
                        if (ioc != null || Sus(ip.S)) Add(t, "SERVICE KEY MODIFIED - Suspicious Image Path" + (ioc != null ? " - " + ioc : ""), "SYSTEM", "Service: " + name + "\r\nImagePath: " + ip.S, "NA", "Persistence,Services,Registry", "Persistence", ioc != null ? "High" : "Medium");
                    }
                foreach (string bk in new[] { "bam\\State\\UserSettings", "bam\\UserSettings", "dam\\State\\UserSettings", "dam\\UserSettings" })
                {
                    int b = h.Find(cs + "\\Services\\" + bk); if (b < 0) continue;
                    foreach (int s in h.SubKeys(b)) { string sid = h.KeyName(s), un; if (!sidNames.TryGetValue(sid, out un)) un = sid; foreach (Hive.V v in h.Values(s)) if (v.Data != null && v.Type == 3 && v.Data.Length >= 8) Exec(U.Ft(v.Data, 0), "BAM / PROGRAM RUN", "SYSTEM", Regex.Replace(v.Name, @"^\\Device\\HarddiskVolume\d+", ""), "", un, false); }
                }
                int ac = h.Find(cs + "\\Control\\Session Manager\\AppCompatCache"); if (ac >= 0) { Hive.V v = h.Value(ac, "AppCompatCache"); if (v != null && v.Data != null) Shim(v.Data, h.LastWrite(ac)); }
            });
        }
        // ShimCache holds the file's own modified time, not a run time, so only known-bad names are reported
        void Shim(byte[] d, long keyTime)
        {
            int o = U.I32(d, 0); if (o != 0x30 && o != 0x34 && o != 0x80) return; HashSet<string> seen = new HashSet<string>();
            while (o + 14 < d.Length)
            {
                string sg = Encoding.ASCII.GetString(d, o, 4); if (sg != "10ts" && sg != "00ts") break;
                int size = U.I32(d, o + 8), pl = U.U16(d, o + 12), q = o + 14; if (size <= 0 || q + pl + 8 > d.Length) break; string p = Encoding.Unicode.GetString(d, q, pl); q += pl;
                if (o >= 0x80 && U.I32(d, 0) == 0x80) { int pk = U.U16(d, q); q += 2 + pk + (sg == "10ts" ? 8 : 0) ; if (q + 8 > d.Length) break; }
                long mt = U.Ft(d, q); if (seen.Add(p)) Exec(keyTime, "SHIMCACHE / FILE PRESENT", "SYSTEM", p, "File modified time: " + U.Iso(mt) + "\r\nRow date is the last ShimCache write (normally the last shutdown), not when the file ran", "NA", true);
                o += 12 + size;
            }
        }
        public void ScanUserHives()
        {
            Hives("NTUSER", (h, f) =>
            {
                string user = U.UserFromPath(f), src = Path.GetFileName(f); const string cv = "Software\\Microsoft\\Windows\\CurrentVersion\\";
                int ua = h.Find(cv + "Explorer\\UserAssist");
                if (ua >= 0) foreach (int g in h.SubKeys(ua))
                    {
                        int c = h.Find(g, "Count"); if (c < 0) continue;
                        foreach (Hive.V v in h.Values(c))
                        {
                            if (v.Data == null) continue; long t; int rc; if (v.Data.Length >= 72) { t = U.Ft(v.Data, 60); rc = U.I32(v.Data, 4); } else if (v.Data.Length == 16) { t = U.Ft(v.Data, 8); rc = U.I32(v.Data, 4) - 5; } else continue;
                            string p = Rot13(v.Name); if (p.StartsWith("UEME_CTL")) continue; foreach (KeyValuePair<string, string> kv in guids) if (p.StartsWith(kv.Key, StringComparison.OrdinalIgnoreCase)) p = kv.Value + p.Substring(kv.Key.Length);
                            Exec(t, "USER ASSIST / PROGRAM RUN", src, p, "Run count: " + rc, user, false);
                        }
                    }
                RunKeys(h, new[] { cv + "Run", cv + "RunOnce" }, src, user);
                int ts = h.Find("Software\\Microsoft\\Terminal Server Client\\Servers");
                if (ts >= 0) foreach (int s in h.SubKeys(ts))
                    {
                        long t = h.LastWrite(s); if (!In(t)) continue; Hive.V uh = h.Value(s, "UsernameHint"); string hint = uh == null ? "" : uh.S, rem = h.KeyName(s); OnRdp("Outbound", rem, hint.Length > 0 ? hint : user, t, "Registry Terminal Server Client");
                        Add(t, "Remote Desktop - Outbound Connection (Registry)", src, "Server: " + rem + "\r\nUsernameHint: " + hint, user, "Lateral Movement,RDP", "Lateral Movement", "Medium");
                    }
                int mp = h.Find(cv + "Explorer\\MountPoints2"); if (mp >= 0) foreach (int s in h.SubKeys(mp)) { string n = h.KeyName(s); if (n.StartsWith("##") && In(h.LastWrite(s))) Add(h.LastWrite(s), "NETWORK SHARE MOUNTED", src, n.Replace('#', '\\'), user, "Lateral Movement,Share Access", "Lateral Movement", "Low"); }
                int rm = h.Find(cv + "Explorer\\RunMRU");
                if (rm >= 0 && In(h.LastWrite(rm)))
                {
                    List<Hive.V> vs = h.Values(rm); Hive.V o = vs.FirstOrDefault(x => x.Name == "MRUList"); string ord = o == null ? "" : o.S;
                    if (ord.Length > 0) Add(h.LastWrite(rm), "RUN DIALOG COMMANDS", src, "Newest first (row date applies to the first only):\r\n" + string.Join("\r\n", ord.Select(x => vs.FirstOrDefault(v => v.Name == x.ToString())).Where(v => v != null).Select(v => v.S.Replace("\\1", ""))), user, "Hands on Keyboard,Program Execution", "Execution", "Low");
                }
            });
        }
        public void ScanAmcache()
        {
            Hives("Amcache", (h, f) =>
            {
                string root = h.Find("Root") >= 0 ? "Root\\" : ""; string src = U.Base(f);
                int a = h.Find(root + "File"); if (a >= 0) foreach (int v in h.SubKeys(a)) foreach (int k in h.SubKeys(v))
                        {
                            Hive.V p = h.Value(k, "15"); if (p == null) continue; Hive.V t = h.Value(k, "17"), s = h.Value(k, "101"); long tm = t != null && t.Data != null && t.Data.Length >= 8 ? U.Ft(t.Data, 0) : h.LastWrite(k);
                            Exec(tm, "AMCACHE / PROGRAM RUN", src, p.S, s == null ? "" : "SHA1: " + Sha1(s.S), "NA", false);
                        }
                a = h.Find(root + "InventoryApplicationFile"); if (a >= 0) foreach (int k in h.SubKeys(a))
                    {
                        List<Hive.V> vs = h.Values(k); Func<string, string> g = n => { foreach (Hive.V x in vs) if (x.Name.Equals(n, StringComparison.OrdinalIgnoreCase)) return x.S; return ""; }; string p = g("LowerCaseLongPath"); if (p.Length == 0) continue;
                        Exec(h.LastWrite(k), "AMCACHE / PROGRAM RUN", src, p, "SHA1: " + Sha1(g("FileId")) + "\r\nPublisher: " + g("Publisher") + "\r\nProduct: " + g("ProductName") + " " + g("Version") + "\r\nLink date: " + g("LinkDate"), "NA", false);
                    }
            });
        }
        static string Sha1(string s) { return s.Length == 44 && s.StartsWith("0000") ? s.Substring(4) : s; }

        // ------------------------------------------------ text artifacts
        public void ScanConsoleHistory()
        {
            foreach (string f in Get("PowerShell History"))
            {
                try
                {
                    string user = U.UserFromPath(f); long t = File.GetLastWriteTimeUtc(f).Ticks; string when = "collected file's modified time";
                    if (mft != null) for (int i = 0; i < mft.Count; i++) if (mft.Name[i] != null && (mft.Flags[i] & 1) != 0 && mft.Name[i].Equals("ConsoleHost_history.txt", StringComparison.OrdinalIgnoreCase) && Has(mft.FullName(i), "\\Users\\" + user + "\\")) { t = mft.Mod[i]; when = "MFT modified time"; }
                    string[] lines = File.ReadAllLines(f); int hits = 0;
                    if (t >= t0) for (int n = 0; n < lines.Length; n++)
                        {
                            string l = lines[n], ioc = IocHit(l); string note = l + "\r\nLine " + (n + 1) + " of " + lines.Length + ". PowerShell history has no per-command time; row date is the " + when + ", i.e. the latest it could have run";
                            if (ioc != null) { hits++; Add(t, "Known Bad File Name - " + ioc + " (PowerShell history)", "ConsoleHost_history.txt", note, user, "Known Files", "Execution", "High"); }
                            psM.Scan(l, psSt); for (int s = 0; s < psM.Sigs.Count; s++) { string r = psM.Eval(s, psSt, null); if (r == null) continue; hits++; Sig g = psM.Sigs[s]; Add(t, g.Detection.Trim() + (r.Length > 0 ? " - " + r : "") + " (PowerShell history)", "ConsoleHost_history.txt", note, user, g.Tags, g.Category, g.Severity); }
                        }
                    Cov("PowerShell History", Rel(f), lines.Length, hits, 0, t >= t0 ? "OK" : "OK - last changed before the incident window");
                }
                catch (Exception x) { Cov("PowerShell History", Rel(f), 0, 0, 1, "ERROR: " + x.Message); }
            }
        }
        public void ScanLastActivity()
        {
            foreach (string f in Get("LastActivityView"))
            {
                int n = 0, hit = 0, bad = 0;
                try
                {
                    foreach (string tr in Regex.Split(File.ReadAllText(f), @"<tr[^>]*>", RegexOptions.IgnoreCase))
                    {
                        string[] td = Regex.Split(tr, @"<td[^>]*>", RegexOptions.IgnoreCase).Skip(1).Select(x => global::System.Net.WebUtility.HtmlDecode(Regex.Replace(x, "<[^>]+>", "")).Trim()).ToArray(); if (td.Length < 6) continue; n++;
                        DateTime d; if (!DateTime.TryParse(td[0], out d)) { bad++; continue; }
                        long t; try { t = TimeZoneInfo.ConvertTimeToUtc(DateTime.SpecifyKind(d, DateTimeKind.Unspecified), tz).Ticks; } catch (ArgumentException) { t = d.Ticks - tz.BaseUtcOffset.Ticks; }
                        if (!In(t)) continue; if ((Has(td[1], "User Logon") || Has(td[1], "User Logoff")) && !Accounts.Any(a => Has(td[4], a))) continue;
                        hit++; Add(t, td[1], "Last Activity Report - HTML", "File: " + td[2] + "\r\nPath: " + td[3] + "\r\nMore: " + td[4], "NA", "Informational", "Informational", "Info");
                        string ioc = IocHit(td[2] + "\n" + td[3]); if (ioc != null) Add(t, "Compromised File IOC - " + ioc + " (LastActivityView)", "Last Activity Report - HTML", td[1] + "\r\n" + td[3], "NA", "Known Files", "Execution", "High");
                    }
                    Cov("LastActivityView", Rel(f), n, hit, bad, "OK");
                }
                catch (Exception x) { Cov("LastActivityView", Rel(f), n, hit, 1, "ERROR: " + x.Message); }
            }
        }
        public int AddUrl(DateTime t, string url, string title, string user, string src)
        {
            if (!In(t.Ticks)) return 0; bool any = false; string notes = url + (string.IsNullOrEmpty(title) ? "" : "\r\nTitle: " + title);
            urlM.Scan(url, urlSt);
            for (int s = 0; s < urlM.Sigs.Count; s++) { string r = urlM.Eval(s, urlSt, null); if (r == null) continue; any = true; Sig g = urlM.Sigs[s]; Add(t.Ticks, g.Detection.Trim() + (r.Length > 0 ? " - " + r : ""), src, notes, user, g.Tags, g.Category, g.Severity); }
            string ioc = IocHit(url); if (ioc != null) { any = true; Add(t.Ticks, "Known Bad File Name - " + ioc + " (Web History)", src, notes, user, "Known Files,Tools Download", "Command and Control", "High"); }
            foreach (string h in BadHosts) if (h.Length > 3 && Has(url, h)) { any = true; Add(t.Ticks, "Known Compromised Host - " + h + " (Web History)", src, notes, user, "Compromised Systems,C2,Malware Domains", "Command and Control", "High"); }
            if (!any) Add(t.Ticks, "WEB HISTORY", src, notes, user, "Informational,Web Browsing", "Informational", "Info"); return 1;
        }

        // ------------------------------------------------ output
        public const string Header = "\"Date\",\"System\",\"Detection Type\",\"Source\",\"Notes\",\"Username\",\"Tags\",\"Category\",\"Include\",\"Severity\",\"Host Local Time\",\"Event ID\",\"Record ID\"";
        public static int SevRank(string s) { switch ((s ?? "").ToLowerInvariant()) { case "critical": return 5; case "high": return 4; case "medium": return 3; case "low": return 2; } return 1; }
        public void Finish()
        {
            FinishTzIfNeeded(); List<Row> o = rows.OrderBy(r => r.T).ToList(); HashSet<ulong> seen = new HashSet<ulong>(); List<string> lines = new List<string>(o.Count); Dictionary<string, Stat> st = new Dictionary<string, Stat>(); HashSet<string> firstSeen = new HashSet<string>(); long dup = 0;
            foreach (Row r in o)
            {
                ulong k = U.Fnv(U.Fnv(U.Fnv(U.Fnv(14695981039346656037UL ^ (ulong)r.T, r.Det), r.Source), r.Notes), r.Rec.ToString()); if (!seen.Add(k)) { dup++; continue; } // same record collected twice (volume shadow copies, duplicate rules)
                string user = string.IsNullOrEmpty(r.User) ? "NA" : r.User, un; if (sidNames.TryGetValue(user, out un)) user = un;
                DateTime l = Local(r.T); bool web = r.Det.StartsWith("WEB HISTORY"); string det = r.Det + (!web && (l.Hour >= 22 || l.Hour < 6) ? " - SUSPICIOUS HOURS" : "");
                StringBuilder b = new StringBuilder(r.Notes.Length + 300); string d = U.Iso(r.T);
                b.Append('"').Append(d).Append("\",").Append(U.Csv(System)).Append(',').Append(U.Csv(det)).Append(',').Append(U.Csv(r.Source)).Append(',').Append(U.Csv(r.Notes)).Append(',').Append(U.Csv(user)).Append(',').Append(U.Csv(r.Tags)).Append(',').Append(U.Csv(r.Cat)).Append(",\"\",\"").Append(r.Sev).Append("\",\"").Append(l.ToString("yyyy-MM-ddTHH:mm:ss", CultureInfo.InvariantCulture)).Append("\",\"").Append(r.Eid > 0 ? r.Eid.ToString() : "").Append("\",\"").Append(r.Rec > 0 ? r.Rec.ToString() : "").Append('"');
                if (HashIt) { string fh = U.Sha(System + "|" + r.Source + "|" + r.Det + "|" + user); b.Append(",\"").Append(U.Sha(d + "|" + System + "|" + r.Source + "|" + r.Det + "|" + r.Rec + "|" + r.Notes)).Append("\",\"").Append(fh).Append("\",\"").Append(firstSeen.Add(fh) ? "Yes" : "No").Append('"'); }
                lines.Add(b.ToString());
                Stat s; if (!st.TryGetValue(r.Det + "|" + r.Sev, out s)) { string ex = Brief(r.Notes); ex = ex.Length > 400 ? ex.Substring(0, 400) + "..." : ex; st[r.Det + "|" + r.Sev] = s = new Stat { System = System, Severity = r.Sev, Detection = r.Det, Category = r.Cat, First = d, Example = ex }; }
                s.Count++; s.Last = d;
            }
            using (StreamWriter w = new StreamWriter(OutCsv, false, new UTF8Encoding(true), 1 << 20)) { w.WriteLine(Header + (HashIt ? ",\"ID\",\"FHash\",\"FirstSigHost\"" : "")); for (int i = lines.Count - 1; i >= 0; i--) w.WriteLine(lines[i]); }
            RowsWritten = lines.Count; Stats = st.Values.ToList(); foreach (Logon l in logons.Values) { l.First = U.Iso(l.F); l.Last = U.Iso(l.L); Logons.Add(l); } foreach (Rdp r in rdps.Values) { r.First = U.Iso(r.F); r.Last = U.Iso(r.L); Rdps.Add(r); }
            Log("Timeline written: " + RowsWritten + " rows, " + dup + " duplicates removed");
        }
        static readonly Regex rxKey = new Regex(@"^(?:CommandLine|ProcessCommandLine|NewProcessName|ImagePath|ServiceName|ServiceFileName|TaskName|ScriptBlockText|HostApplication|TargetUserName|SubjectUserName|MemberSid|IpAddress|GrantedAccess|TargetImage|SourceImage|PipeName|ObjectDN|ShareName|New Value): .+", RegexOptions.Multiline);
        static string Brief(string n) { string[] m = rxKey.Matches(n).Cast<Match>().Select(x => x.Value.TrimEnd()).Take(4).ToArray(); return m.Length > 0 ? string.Join("\r\n", m) : n; }
        void FinishTzIfNeeded() { if (tz == null) FinishTz(); }
    }

    // ---------------------------------------------------------------- antivirus sweep (runs before the incident window is chosen)
    public class AvHit { public string TIME, SYSTEM, PRODUCT, FILE, DETECTION; internal long T; }
    public class AvScan
    {
        public List<AvHit> Hits = new List<AvHit>(); public List<string> FileNames = new List<string>(), Users = new List<string>(), Errors = new List<string>();
        static readonly Regex rxPath = new Regex(@"(?:[A-Za-z]:|\\\\[^\\\s]+)\\[^;|<>""*?\r\n]+"), rxUser = new Regex(@"\\Users\\([^\\]+)\\", RegexOptions.IgnoreCase);
        static readonly HashSet<string> skip = new HashSet<string>("powershell.exe pwsh.exe cmd.exe explorer.exe svchost.exe rundll32.exe regsvr32.exe wscript.exe cscript.exe mshta.exe services.exe lsass.exe winlogon.exe chrome.exe msedge.exe firefox.exe iexplore.exe outlook.exe winword.exe excel.exe conhost.exe taskhostw.exe wmiprvse.exe msiexec.exe setup.exe install.exe".Split(' '), StringComparer.OrdinalIgnoreCase);
        static readonly HashSet<string> exts = new HashSet<string>(".exe .dll .ps1 .psm1 .bat .cmd .vbs .vbe .js .jse .hta .wsf .scr .com .zip .7z .rar .iso .img .msi .sys .bin .dat .docm .xlsm .lnk .jar .py .aspx .php .dmp".Split(' '), StringComparer.OrdinalIgnoreCase);
        public void Run(string root, int threads)
        {
            List<string> fs = new List<string>(); Find(root, fs, 0); object g = new object(); HashSet<string> names = new HashSet<string>(StringComparer.OrdinalIgnoreCase), users = new HashSet<string>(StringComparer.OrdinalIgnoreCase); HashSet<string> seen = new HashSet<string>();
            Parallel.ForEach(fs, new ParallelOptions { MaxDegreeOfParallelism = Math.Max(1, threads) }, f =>
            {
                string n = Path.GetFileName(f), prod; int[] ids; if (!Kind(n, out prod, out ids)) return;
                try
                {
                    new EvtxReader().Read(f, id => ids == null || Array.IndexOf(ids, id) >= 0, e =>
                    {
                        string p = prod; if (p == "Application") { if (e.Provider.IndexOf("Symantec", StringComparison.OrdinalIgnoreCase) < 0) return; p = "Symantec"; }
                        string t = e.ValueText(); if (p == "Symantec" && e.Id == 51 && t.IndexOf("Security Risk Found", StringComparison.OrdinalIgnoreCase) < 0) return; string file = "";
                        lock (g)
                        {
                            if (!seen.Add(e.Computer + e.Time + n + e.Rec)) return;
                            foreach (Match m in rxPath.Matches(t))
                            {
                                string x = Regex.Split(m.Value, @"\s+(?:by|Action|Scan|Location):|->")[0].Trim(); string b = x.Substring(x.LastIndexOf('\\') + 1).Trim(); int dot = b.LastIndexOf('.'); if (dot <= 0 || !exts.Contains(b.Substring(dot))) continue;
                                if (file.Length == 0) file = x; if (b.Length > 5 && !skip.Contains(b)) names.Add(b);
                            }
                            foreach (Match m in rxUser.Matches(t)) { string u = m.Groups[1].Value; if (!u.Equals("Public", StringComparison.OrdinalIgnoreCase) && !u.StartsWith("Default", StringComparison.OrdinalIgnoreCase)) users.Add(u); }
                            Hits.Add(new AvHit { T = e.Time, TIME = U.Iso(e.Time), SYSTEM = e.Computer, PRODUCT = p, FILE = file, DETECTION = e.Notes() });
                        }
                    });
                }
                catch (Exception x) { lock (g) Errors.Add(f + ": " + x.Message); }
            });
            Hits = Hits.OrderByDescending(h => h.T).ToList(); FileNames = names.OrderBy(x => x).ToList(); Users = users.OrderBy(x => x).ToList();
        }
        static bool Kind(string n, out string p, out int[] ids)
        {
            string l = n.ToLowerInvariant(); p = null; ids = null;
            if (l.Contains("windows defender") && l.Contains("operational")) { p = "Windows Defender"; ids = new[] { 1006, 1007, 1015, 1116, 1117, 1118, 1119, 1126 }; }
            else if (l.Contains("symantec endpoint protection client")) { p = "Symantec"; ids = new[] { 51, 45 }; }
            else if (l == "application.evtx") { p = "Application"; ids = new[] { 51 }; }
            else if (l.Contains("crowdstrike-falcon")) { p = "CrowdStrike"; ids = new[] { 3, 4, 9 }; }
            else if (l.Contains("sentinelon")) { p = "SentinelOne"; ids = new[] { 31 }; }
            else if (l == "behavioralprotection.evtx" || l == "scriptprotection.evtx" || l == "maliciousactivityprotection.evtx" || l == "systemprocessprotection.evtx") p = "Cisco AMP";
            return p != null;
        }
        static void Find(string d, List<string> o, int n)
        {
            if (n > 60) return; try { o.AddRange(Directory.GetFiles(d, "*.evtx")); foreach (string s in Directory.GetDirectories(d)) if ((File.GetAttributes(s) & FileAttributes.ReparsePoint) == 0) Find(s, o, n + 1); } catch (Exception) { }
        }
    }

    // ---------------------------------------------------------------- merge the per-system timelines (already sorted) without loading them into memory
    public static class Merge
    {
        class Src : IDisposable
        {
            StreamReader r; public string Cur, Key; public string Head;
            public Src(string p) { r = new StreamReader(p, Encoding.UTF8, true, 1 << 16); Head = r.ReadLine(); Next(); }
            public void Next()
            {
                StringBuilder b = null; string s = null; int q = 0;
                while (true)
                {
                    string l = r.ReadLine(); if (l == null) { Cur = b == null ? null : b.ToString(); break; }
                    for (int i = 0; i < l.Length; i++) if (l[i] == '"') q++;
                    if (b == null) s = l; else { b.Append("\r\n").Append(l); }
                    if ((q & 1) == 0) { Cur = b == null ? s : b.ToString(); break; }
                    if (b == null) b = new StringBuilder(s);
                }
                Key = Cur == null ? null : Cur.Length > 20 ? Cur.Substring(1, 19) : "";
            }
            public void Dispose() { r.Dispose(); }
        }
        public static List<string> Split(string l)
        {
            List<string> r = new List<string>(); StringBuilder b = new StringBuilder(); bool q = false;
            for (int i = 0; i < l.Length; i++) { char c = l[i]; if (q) { if (c == '"') { if (i + 1 < l.Length && l[i + 1] == '"') { b.Append('"'); i++; } else q = false; } else b.Append(c); } else if (c == '"') q = true; else if (c == ',') { r.Add(b.ToString()); b.Length = 0; } else b.Append(c); }
            r.Add(b.ToString()); return r;
        }
        static readonly string[] opened = { "Open file or folder", "Select file in open/save dialog-box", "View Folder in Explorer", "SHELLBAG", "File Opened LNK Created" };
        public static Dictionary<string, long> Days = new Dictionary<string, long>(); // "system|yyyy-MM-dd" -> critical + high rows
        public static long[] Run(string[] files, string complete, string priority, string fileAct)
        {
            List<Src> s = new List<Src>(); long n = 0, p = 0, a = 0; UTF8Encoding enc = new UTF8Encoding(true);
            try
            {
                foreach (string f in files) s.Add(new Src(f)); string head = s.Count > 0 ? s[0].Head : HostScan.Header;
                using (StreamWriter w = new StreamWriter(complete, false, enc, 1 << 20)) using (StreamWriter wp = new StreamWriter(priority, false, enc, 1 << 18)) using (StreamWriter wf = new StreamWriter(fileAct, false, enc, 1 << 18))
                {
                    w.WriteLine(head); wp.WriteLine(head); wf.WriteLine(head);
                    while (true)
                    {
                        Src b = null; foreach (Src x in s) if (x.Cur != null && (b == null || string.CompareOrdinal(x.Key, b.Key) > 0)) b = x; if (b == null) break;
                        w.WriteLine(b.Cur); n++; List<string> c = Split(b.Cur);
                        if (c.Count > 9) { if (HostScan.SevRank(c[9]) >= 4) { wp.WriteLine(b.Cur); p++; string dk = c[1] + "|" + c[0].Substring(0, 10); long dv; Days.TryGetValue(dk, out dv); Days[dk] = dv + 1; } foreach (string o in opened) if (c[2].IndexOf(o, StringComparison.OrdinalIgnoreCase) >= 0) { wf.WriteLine(b.Cur); a++; break; } }
                        b.Next();
                    }
                }
            }
            finally { foreach (Src x in s) x.Dispose(); }
            return new[] { n, p, a };
        }
    }
}
'@
#endregion

#region ------------------------------------------------------------ the per-system background job
$scriptBlock_process_host = {
    param([string]$WorkDir, [string]$Folder, [string]$ComputerName, [string]$SafeName)
    $ErrorActionPreference = 'Stop'
    $job = Import-Clixml (Join-Path $WorkDir 'job.clixml')
    Add-Type -Path (Join-Path $WorkDir 'D2FAP.Engine.dll')
    $tmp = Join-Path $WorkDir "tmp_$SafeName"; [void](New-Item $tmp -ItemType Directory -Force)
    $scan = New-Object D2FAP.HostScan
    $scan.System = $ComputerName; $scan.RootDir = $Folder; $scan.Start = $job.Start; $scan.End = $job.End
    $scan.Strict = $job.Strict; $scan.HashIt = $job.HashIt; $scan.Threads = $job.ThreadsPerHost; $scan.DefaultTz = $job.DefaultTz; $scan.BruteForce = $job.BruteForce
    $scan.Accounts = [string[]]@($job.Accounts); $scan.BadHosts = [string[]]@($job.BadHosts); $scan.IocFiles = [string[]]@($job.IocFiles)
    $scan.LogFile = Join-Path $WorkDir "$SafeName.log"
    $scan.MftCsv = Join-Path $job.MftDir "$($SafeName)_mft_all_incident_timeline.csv"
    $scan.OutCsv = Join-Path $job.TimelineDir "$SafeName.csv"
    foreach ($h in $job.Sigs) {
        $s = New-Object D2FAP.Sig
        foreach ($p in 'Detection', 'Source', 'Category', 'Tags', 'Severity', 'Provider', 'All', 'Mode') { $s.$p = $h[$p] }
        $s.Ids = [int[]]@($h.Ids); $s.FileNames = [string[]]@($h.FileNames); $s.Terms = [string[]]@($h.Terms); $s.Exclude = [string[]]@($h.Exclude)
        foreach ($k in @($h.Fields.Keys)) { $s.AddField($k, [string[]]@($h.Fields[$k])) }
        $scan.Sigs.Add($s)
    }
    function Step([string]$Name, [scriptblock]$Do) {
        $sw = [Diagnostics.Stopwatch]::StartNew(); $scan.Log("$Name - started")
        try { & $Do; $scan.Log("$Name - finished in $([math]::Round($sw.Elapsed.TotalSeconds, 1)) s") }
        catch { $m = $_.Exception.GetBaseException().Message; $scan.Cov($Name, '', 0, 0, 1, "ERROR: $m"); $scan.Log("$Name - ERROR: $m $($_.InvocationInfo.PositionMessage)") }
    }
    # Runs an external parser with a time limit so one bad file cannot hang the whole system
    function Invoke-Tool([string]$Exe, [string]$Arguments, [int]$Minutes = 10) {
        $p = Start-Process -FilePath $Exe -ArgumentList $Arguments -PassThru -WindowStyle Hidden
        $null = $p.Handle
        if (!$p.WaitForExit($Minutes * 60000)) { $p.Kill(); throw "$(Split-Path $Exe -Leaf) did not finish within $Minutes minutes" }
    }
    function Get-Col($Row, [string]$Name) { $c = $Row.PSObject.Properties[$Name]; if ($c) { "$($c.Value)" } else { '' } }

    Step 'File inventory' { $scan.Init() }
    Step 'Registry (SOFTWARE, SYSTEM)' { $scan.ScanSystemHives() }
    Step 'Event logs' { $scan.ScanEvents() }
    Step 'Time zone' { $scan.FinishTz() }
    Step 'MFT' { $scan.ScanMft() }
    Step 'USN journal' { $scan.ScanUsn() }
    Step 'Prefetch' { $scan.ScanPrefetch() }
    Step 'Registry (NTUSER)' { $scan.ScanUserHives() }
    Step 'Amcache' { $scan.ScanAmcache() }
    Step 'PowerShell history' { $scan.ScanConsoleHistory() }
    Step 'LastActivityView' { $scan.ScanLastActivity() }

    Step 'Browser history' {
        $kinds = @{ 'Chrome History' = 'ChromeFiles'; 'IE-Edge WebCache' = 'IE10Files'; 'Firefox History' = 'FirefoxFiles' }
        $n = 0
        foreach ($kind in @($kinds.Keys)) {
            foreach ($file in $scan.Get($kind)) {
                $rel = $file.Substring($Folder.Length).TrimStart('\', '/')
                if (!$job.Bhv) { $scan.Cov($kind, $rel, 0, 0, 1, 'SKIPPED - BrowsingHistoryView.exe not available'); continue }
                try {
                    $n++; $csv = Join-Path $tmp "history_$n.csv"
                    Invoke-Tool $job.Bhv "/HistorySource 6 /CustomFiles.$($kinds[$kind]) `"$file`" /scomma `"$csv`" /VisitTimeFilterType 1 /ShowTimeInGMT 1"
                    if (!(Test-Path -LiteralPath $csv)) { $scan.Cov($kind, $rel, 0, 0, 1, 'ERROR: BrowsingHistoryView produced no output'); continue }
                    $user = [D2FAP.U]::UserFromPath($file); $rows = 0; $kept = 0; $bad = 0
                    Import-Csv -LiteralPath $csv | ForEach-Object {
                        $rows++; $when = [datetime]::MinValue
                        if ([datetime]::TryParse((Get-Col $_ 'Visit Time'), [ref]$when)) { $kept += $scan.AddUrl($when, (Get-Col $_ 'URL'), (Get-Col $_ 'Title'), $user, $rel) } else { $bad++ }
                    }
                    $scan.Cov($kind, $rel, $rows, $kept, $bad, $(if ($rows) { 'OK' } else { 'NO RECORDS' }))
                }
                catch { $scan.Cov($kind, $rel, 0, 0, 1, "ERROR: $($_.Exception.Message)") }
            }
        }
    }

    Step 'Shellbags' {
        # Windows 7 and later keep most shellbags in UsrClass.dat, so both hives are needed
        $hives = @($scan.Get('NTUSER')) + @($scan.Get('UsrClass'))
        if ($hives.Count -gt 0 -and !$job.Sbe) { $scan.Cov('Shellbags', '', 0, 0, 1, 'SKIPPED - SBECmd.exe not available') }
        elseif ($hives.Count -gt 0) {
            $in = Join-Path $tmp 'hives'; $out = Join-Path $tmp 'shellbags'; [void](New-Item $in, $out -ItemType Directory -Force)
            $owner = @{}; $n = 0
            foreach ($hive in $hives) {
                $n++; $user = [D2FAP.U]::UserFromPath($hive); $type = if ($hive -match 'UsrClass\.dat$') { 'UsrClass.dat' } else { 'NTUSER.DAT' }
                $name = "$($n)_$($user -replace '[^\w.\-]', '_')_$type"; $owner[$name] = $user
                Copy-Item -LiteralPath $hive -Destination (Join-Path $in $name) -Force
                foreach ($log in '.LOG1', '.LOG2') { if (Test-Path -LiteralPath "$hive$log") { Copy-Item -LiteralPath "$hive$log" -Destination (Join-Path $in "$name$log") -Force } }
            }
            Get-ChildItem $in -Force | ForEach-Object { $_.Attributes = 'Normal' }
            Invoke-Tool $job.Sbe "-d `"$in`" --csv `"$out`" --dedupe --dt `"yyyy-MM-dd HH:mm:ss`"" 30
            $csvs = @(Get-ChildItem $out -Filter *.csv -Recurse | Where-Object { $_.Name -notlike '!*' }); $dedup = @($csvs | Where-Object { $_.Name -like '*Dedup*' }); if ($dedup.Count) { $csvs = $dedup }
            $rows = 0; $kept = 0
            foreach ($csv in $csvs) {
                Import-Csv -LiteralPath $csv.FullName | ForEach-Object {
                    $rows++; $src = Split-Path (Get-Col $_ 'SourceFile') -Leaf; $user = if ($owner.ContainsKey($src)) { $owner[$src] } else { $src }
                    foreach ($col in 'LastInteracted', 'LastWriteTime') {
                        $when = [datetime]::MinValue
                        if ([datetime]::TryParse((Get-Col $_ $col), [ref]$when) -and $scan.AddExternal($when, 'SHELLBAG', ($src -replace '^\d+_', ''), "$(Get-Col $_ 'AbsolutePath')`r`nDate is $col", $user, 'Informational,Data Access', 'Collection', 'Info')) { $kept++; break }
                    }
                }
            }
            $scan.Cov('Shellbags', "$($hives.Count) hives", $rows, $kept, 0, $(if ($rows) { 'OK' } else { 'NO RECORDS' }))
        }
    }

    Step 'Write timeline' { $scan.Finish() }
    [pscustomobject]@{
        System = $ComputerName; Rows = $scan.RowsWritten; TimeZone = $scan.TimeZoneName; TimeZoneSource = $scan.TimeZoneSource
        Stats = @($scan.Stats); Coverage = @($scan.Coverage); Logons = @($scan.Logons); Rdp = @($scan.Rdps)
    } | Export-Clixml (Join-Path $WorkDir "$SafeName.result.clixml") -Depth 4
    Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue
}
#endregion

#region ------------------------------------------------------------ HTML report
function Write-Report([string]$Path, $Results, $Stats, $Coverage, $Rdp, $Brute, [long[]]$Counts, [string[]]$Failed) {
    $e = { param($v) [Net.WebUtility]::HtmlEncode("$v") }; $b = New-Object Text.StringBuilder
    $rank = @{ Critical = 5; High = 4; Medium = 3; Low = 2; Info = 1 }
    $crit = [long]($Stats | Where-Object Severity -eq 'Critical' | Measure-Object Count -Sum).Sum; $high = [long]($Stats | Where-Object Severity -eq 'High' | Measure-Object Count -Sum).Sum
    $first = $Stats | Where-Object { $rank[$_.Severity] -ge 4 } | Sort-Object First | Select-Object -First 1
    [void]$b.Append(@"
<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>D2FAP triage report</title><style>
:root{--bg:#f7f8fa;--card:#fff;--ink:#1a2230;--mute:#5c6675;--line:#dfe3ea;--crit:#a3123a;--high:#c2410c;--med:#8a6100;--low:#3d5a80;--hi:#fdf0e8}
@media(prefers-color-scheme:dark){:root{--bg:#12161d;--card:#1b212b;--ink:#e6eaf0;--mute:#9aa5b5;--line:#303947;--crit:#ff7d9c;--high:#ff9d66;--med:#e3bb4f;--low:#93b7e3;--hi:#33261d}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font:14px/1.5 "Segoe UI",system-ui,sans-serif}main{max-width:1320px;margin:auto;padding:28px 20px 60px}
h1{font-size:24px;margin:0 0 4px}h2{font-size:17px;margin:34px 0 4px}p{margin:0 0 10px;color:var(--mute);max-width:85ch}.facts{display:flex;flex-wrap:wrap;gap:10px 34px;margin:18px 0 0;padding:14px 18px;background:var(--card);border:1px solid var(--line);border-radius:6px}
.facts div{color:var(--mute);font-size:12px}.facts b{display:block;color:var(--ink);font-size:19px;font-variant-numeric:tabular-nums}.wrap{overflow-x:auto;background:var(--card);border:1px solid var(--line);border-radius:6px;max-height:640px;overflow-y:auto}
table{border-collapse:collapse;width:100%}th,td{text-align:left;padding:6px 10px;border-bottom:1px solid var(--line);vertical-align:top}th{position:sticky;top:0;background:var(--card);font-size:12px;color:var(--mute);white-space:nowrap;box-shadow:0 1px 0 var(--line)}
td.n{text-align:right;font-variant-numeric:tabular-nums;white-space:nowrap}td.t{white-space:nowrap;font-variant-numeric:tabular-nums}td.x{font:12px/1.45 Consolas,monospace;white-space:pre-wrap;overflow-wrap:anywhere;min-width:260px;max-width:520px}td.d{overflow-wrap:anywhere;min-width:220px}
.Critical{color:var(--crit);font-weight:700}.High{color:var(--high);font-weight:600}.Medium{color:var(--med)}.Low{color:var(--low)}.Info{color:var(--mute)}.hit{background:var(--hi);font-weight:600}.bad{color:var(--crit);font-weight:600}
input,select{font:inherit;padding:7px 10px;border:1px solid var(--line);border-radius:5px;background:var(--card);color:var(--ink);margin:0 8px 10px 0}input{width:min(420px,100%)}</style></head><body><main>
<h1>D2FAP triage report</h1><p>Case $(& $e (Cfg 'case_id' 'not set')) $(& $e (Cfg 'company_short')). Incident window $($script:StartIncidentTime.ToString('yyyy-MM-dd HH:mm')) to $($script:EndIncidentTime.ToString('yyyy-MM-dd HH:mm')) UTC. Generated $((Get-Date).ToUniversalTime().ToString('yyyy-MM-dd HH:mm')) UTC. All times are UTC.</p>
<div class="facts"><div><b>$(@($Results).Count)</b>systems processed</div><div><b class="Critical">$('{0:N0}' -f $crit)</b>critical events</div><div><b class="High">$('{0:N0}' -f $high)</b>high events</div><div><b>$('{0:N0}' -f $Counts[0])</b>timeline rows</div><div><b>$(if ($first) { & $e $first.First.Replace('T', ' ') } else { 'none' })</b>earliest critical/high event$(if ($first) { ' (' + (& $e $first.System) + ')' })</div></div>
"@)
    if ($Failed.Count) { [void]$b.Append("<p class='bad' style='margin-top:14px'>These systems did not finish and are missing or incomplete below: $(& $e ($Failed -join ', ')). See logfile.log.</p>") }
    if ($Counts[0] -gt 1048575) { [void]$b.Append("<p class='bad' style='margin-top:14px'>complete_incident_timeline.csv has more rows than Excel can open (1,048,576). Use Timeline Explorer, or the per-system files.</p>") }

    [void]$b.Append("<h2>Systems</h2><p>Ordered by their first critical or high event, which is often close to the order the attacker reached them.</p><div class='wrap'><table><tr><th>System</th><th>First critical/high</th><th>What it was</th><th>Critical</th><th>High</th><th>Medium</th><th>Rows</th><th>Time zone</th><th>Evidence gaps</th></tr>")
    $sysRows = foreach ($r in $Results) {
        $s = @($Stats | Where-Object System -eq $r.System); $f = $s | Where-Object { $rank[$_.Severity] -ge 4 } | Sort-Object First | Select-Object -First 1
        $sum = @{}; foreach ($x in $s) { $sum[$x.Severity] += [long]$x.Count }
        $gap = @($Coverage | Where-Object { $_.System -eq $r.System -and $_.Status -match '^(NOT COLLECTED|SKIPPED|ERROR|EMPTY)' } | ForEach-Object Artifact | Select-Object -Unique) -join ', '
        [pscustomobject]@{ R = $r; F = $f; S = $sum; Gap = $gap; Key = $(if ($f) { $f.First } else { '9999' }) }
    }
    foreach ($x in ($sysRows | Sort-Object Key)) { [void]$b.Append("<tr><td><b>$(& $e $x.R.System)</b></td><td class='t'>$(if ($x.F) { & $e $x.F.First.Replace('T', ' ') })</td><td class='d'>$(if ($x.F) { & $e $x.F.Detection })</td><td class='n Critical'>$([long]$x.S['Critical'])</td><td class='n High'>$([long]$x.S['High'])</td><td class='n'>$([long]$x.S['Medium'])</td><td class='n'>$('{0:N0}' -f $x.R.Rows)</td><td>$(& $e $x.R.TimeZone)$(if ($x.R.TimeZoneSource -like 'DEFAULT*') { ' <span class="bad">(assumed)</span>' })</td><td class='d'>$(& $e $x.Gap)</td></tr>") }
    [void]$b.Append('</table></div>')

    $days = @([D2FAP.Merge]::Days.Keys | ForEach-Object { $_.Substring($_.LastIndexOf('|') + 1) } | Sort-Object -Unique)
    if ($days.Count) {
        $shown = if ($days.Count -gt 45) { $days | Select-Object -Last 45 } else { $days }
        [void]$b.Append("<h2>Critical and high events per day</h2><p>$(if ($days.Count -gt 45) { 'Last 45 active days. ' })Days with no critical or high events are left out. Highlighted cells are each system's first day with activity.</p><div class='wrap'><table><tr><th>System</th>$(-join ($shown | ForEach-Object { "<th>$_</th>" }))</tr>")
        foreach ($x in ($sysRows | Where-Object F | Sort-Object Key)) {
            [void]$b.Append("<tr><td><b>$(& $e $x.R.System)</b></td>"); $fd = $x.F.First.Substring(0, 10)
            foreach ($d in $shown) { $v = [long]0; [void][D2FAP.Merge]::Days.TryGetValue("$($x.R.System)|$d", [ref]$v); [void]$b.Append("<td class='n$(if ($d -eq $fd) { ' hit' })'>$(if ($v) { '{0:N0}' -f $v })</td>") }
            [void]$b.Append('</tr>')
        }
        [void]$b.Append('</table></div>')
    }

    [void]$b.Append("<h2>Detections</h2><p>One line per detection per system. The matching events are in complete_incident_timeline.csv; filter 'Detection Type' on the name.</p><input id='q' placeholder='Filter by system, detection or evidence' aria-label='Filter'><select id='s' aria-label='Minimum severity'><option value='3'>Medium and above</option><option value='4'>High and above</option><option value='1'>Everything listed</option></select><div class='wrap'><table id='d'><tr><th>Severity</th><th>System</th><th>Detection</th><th>Events</th><th>First</th><th>Last</th><th>First example</th></tr>")
    foreach ($x in ($Stats | Where-Object { $rank[$_.Severity] -ge 2 } | Sort-Object @{ e = { $rank[$_.Severity] }; Descending = $true }, First | Select-Object -First 1500)) { [void]$b.Append("<tr data-s='$($rank[$x.Severity])'><td class='$($x.Severity)'>$($x.Severity)</td><td>$(& $e $x.System)</td><td class='d'>$(& $e $x.Detection)</td><td class='n'>$('{0:N0}' -f $x.Count)</td><td class='t'>$($x.First.Replace('T', ' '))</td><td class='t'>$($x.Last.Replace('T', ' '))</td><td class='x'>$(& $e $x.Example)</td></tr>") }
    [void]$b.Append('</table></div>')

    [void]$b.Append("<h2>Remote Desktop movement</h2><p>Outbound rows show where someone went from this system. A system with many outbound targets may be the attacker's base of operations.</p>")
    if (@($Rdp).Count) {
        [void]$b.Append("<div class='wrap'><table><tr><th>System</th><th>Direction</th><th>Remote</th><th>User</th><th>Count</th><th>First</th><th>Last</th><th>Evidence</th></tr>")
        foreach ($x in ($Rdp | Sort-Object @{ e = 'Direction'; Descending = $true }, System, First | Select-Object -First 1000)) { [void]$b.Append("<tr><td>$(& $e $x.System)</td><td>$($x.Direction)</td><td>$(& $e $x.Remote)</td><td>$(& $e $x.User)</td><td class='n'>$($x.Count)</td><td class='t'>$($x.First.Replace('T', ' '))</td><td class='t'>$($x.Last.Replace('T', ' '))</td><td>$(& $e $x.Evidence)</td></tr>") }
        [void]$b.Append('</table></div>')
    } else { [void]$b.Append('<p>No RDP events were found in the window.</p>') }

    [void]$b.Append("<h2>Evidence coverage</h2><p>What was and was not examined. An empty result only means something if the artifact was actually read. The full list is in evidence_coverage.csv.</p><div class='wrap'><table><tr><th>System</th><th>Artifact</th><th>File</th><th>Records</th><th>Matches</th><th>Errors</th><th>Status</th></tr>")
    foreach ($x in ($Coverage | Where-Object { $_.Status -notlike 'NO SIGNATURE*' } | Sort-Object System, @{ e = { $_.Status -match '^OK' } }, Artifact | Select-Object -First 3000)) { [void]$b.Append("<tr><td>$(& $e $x.System)</td><td>$(& $e $x.Artifact)</td><td class='d'>$(& $e $x.File)</td><td class='n'>$('{0:N0}' -f $x.Records)</td><td class='n'>$('{0:N0}' -f $x.Hits)</td><td class='n'>$('{0:N0}' -f $x.Errors)</td><td$(if ($x.Status -match '^(ERROR|SKIPPED|PARTIAL)') { " class='bad'" })>$(& $e $x.Status)</td></tr>") }
    [void]$b.Append("</table></div><script>var q=document.getElementById('q'),s=document.getElementById('s'),r=[].slice.call(document.querySelectorAll('#d tr')).slice(1);r.forEach(function(x){x.t=x.textContent.toLowerCase()});function f(){var a=q.value.toLowerCase(),m=+s.value;r.forEach(function(x){x.style.display=(+x.dataset.s>=m&&x.t.indexOf(a)>=0)?'':'none'})}q.oninput=f;s.onchange=f;f()</script></main></body></html>")
    [IO.File]::WriteAllText($Path, $b.ToString(), (New-Object Text.UTF8Encoding $false))
}
#endregion

#region ------------------------------------------------------------ external tools
function Get-Tool([string]$Exe, [string]$TempDir, [string[]]$Urls) {
    $target = Join-Path $TempDir $Exe
    if (Test-Path -LiteralPath $target) { return $target }
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
    foreach ($url in $Urls) {
        $zip = Join-Path $script:work "$Exe.zip"; $dir = Join-Path $script:work "$Exe.unzip"
        try {
            Say "$Exe not found - downloading $url"
            $old = $ProgressPreference; $ProgressPreference = 'SilentlyContinue'
            try { Invoke-WebRequest -Uri $url -OutFile $zip -UseBasicParsing -TimeoutSec 60 } finally { $ProgressPreference = $old }
            Expand-Archive -LiteralPath $zip -DestinationPath $dir -Force
            $found = Get-ChildItem $dir -Recurse -Filter $Exe | Select-Object -First 1
            if (!$found) { throw "$Exe was not in the archive" }
            Copy-Item -Path (Join-Path $found.DirectoryName '*') -Destination $TempDir -Recurse -Force
            Say "$Exe SHA256 $((Get-FileHash -LiteralPath $target).Hash)"
            return $target
        }
        catch { Say "Could not get $Exe from $url : $($_.Exception.Message)" 'Yellow' }
    }
    Say "WARNING: $Exe is not available, so that artifact will be skipped. Put $Exe in $TempDir and run again to include it." 'Yellow'
    return ''
}
#endregion

#region ------------------------------------------------------------ main
Say 'Starting Analysis'
$onWindows = $env:OS -eq 'Windows_NT'

# --- signatures
$yaml_path = Cfg 'yaml_signature_directory' (Join-Path $PSScriptRoot 'yamls')
while (!(Test-Path -LiteralPath $yaml_path)) { if ($Config) { throw "YAML signature directory not found: $yaml_path" }; $yaml_path = Read-Host -Prompt 'Full path to the YAML signature directory' }
$sigs = New-Object Collections.ArrayList; $seenSig = @{}
foreach ($f in (Get-ChildItem -LiteralPath $yaml_path -Recurse -File | Where-Object { $_.Extension -in '.yaml', '.yml', '' } | Sort-Object FullName)) {
    $r = Read-Signature $f.FullName; if (!$r) { continue }
    $t = New-SigTable $r
    $id = ($t.Detection, ($t.Ids -join ','), ($t.FileNames -join ','), ($t.Terms -join '|'), ($t.Fields.Keys -join ',')) -join '~'
    if ($seenSig[$id]) { continue }; $seenSig[$id] = $true      # the same rule saved twice would double every row
    Test-SigLog $t $f.FullName; [void]$sigs.Add($t)
}
if ($sigs.Count -eq 0) { throw "No YAML signatures found in $yaml_path" }
Say "Loaded $($sigs.Count) YAML signatures from $yaml_path"

# --- input and output folders
$base_path = Cfg 'input_data_dir'
if (!$base_path) { $base_path = Read-FolderBrowserDialog 'Select the directory that holds one folder of unzipped artifacts per system (and ONLY those folders)' }
if (!$base_path -or !(Test-Path -LiteralPath $base_path)) { throw "Input directory not found: '$base_path'" }
$base_path = (Resolve-Path -LiteralPath $base_path).ProviderPath
$user_out = Cfg 'output_data_dir'
if (!$user_out -and !$Config) { $user_out = Read-Host -Prompt 'Full path to the output directory - leave blank for the desktop' }
if (!$user_out) { $user_out = [Environment]::GetFolderPath('Desktop'); if (!$user_out) { $user_out = $PWD.ProviderPath } }
if (!(Test-Path -LiteralPath $user_out)) { throw "Output directory not found: $user_out" }
$final_output = Join-Path (Resolve-Path -LiteralPath $user_out).ProviderPath "IR_$(Get-Date -Format 'yyyy.MM.ddHHmm')"
if (Test-Path -LiteralPath $final_output) { $final_output += (Get-Date -Format 'ss') }
$mftdir = Join-Path $final_output 'mft'; $systimeline = Join-Path $final_output 'system_timelines'
[void](New-Item -Path $final_output, $mftdir, $systimeline -ItemType Directory -Force)
$script:scriptlog = Join-Path $final_output 'logfile.log'
$temp_dir = Cfg 'temp_directory' $(if ($onWindows) { 'C:\Temp' } else { [IO.Path]::GetTempPath() })
if (!(Test-Path -LiteralPath $temp_dir)) { [void](New-Item -Path $temp_dir -ItemType Directory -Force) }
$script:work = Join-Path $temp_dir "D2FAP_$([guid]::NewGuid().ToString('N').Substring(0, 12))"
[void](New-Item -Path $script:work -ItemType Directory)
Say "Output folder: $final_output"

# --- engine
$dll = Join-Path $script:work 'D2FAP.Engine.dll'
$add = @{ TypeDefinition = $EngineSource; OutputAssembly = $dll; Language = 'CSharp'; IgnoreWarnings = $true; WarningAction = 'SilentlyContinue' }
if ($PSVersionTable.PSVersion.Major -lt 6) { $add.ReferencedAssemblies = 'System', 'System.Core' }
Add-Type @add
[void][Reflection.Assembly]::Load([IO.File]::ReadAllBytes($dll))   # loaded from memory so the working folder can be removed at the end

$Bhv = ''; $Sbe = ''
if ($onWindows) {
    $Bhv = Get-Tool 'BrowsingHistoryView.exe' $temp_dir @('https://www.nirsoft.net/utils/browsinghistoryview-x64.zip', 'https://www.nirsoft.net/utils/browsinghistoryview.zip')
    $Sbe = Get-Tool 'SBECmd.exe' $temp_dir @('https://download.ericzimmermanstools.com/SBECmd.zip', 'https://download.ericzimmermanstools.com/net9/SBECmd.zip', 'https://f001.backblazeb2.com/file/EricZimmermanTools/SBECmd.zip')
}

# --- systems
$vhdx = @(Get-ChildItem -LiteralPath $base_path -Recurse -Filter *.vhdx -File)
$systems = @(
    if ($vhdx.Count) { foreach ($f in $vhdx) { [pscustomobject]@{ Name = ($f.BaseName -split '\.')[0].Split('_')[-1]; Path = $f.FullName; Vhdx = $true } } }
    else { foreach ($d in (Get-ChildItem -LiteralPath $base_path -Directory)) { [pscustomobject]@{ Name = $d.Name.Split('_')[0]; Path = $d.FullName; Vhdx = $false } } }
)
if ($systems.Count -eq 0) { throw "No system folders or .vhdx files found in $base_path" }
$used = @{}
foreach ($s in $systems) {
    $safe = $s.Name -replace '[^\w.\-]', '_'; $k = $safe; $n = 1; while ($used[$k]) { $n++; $k = "$($safe)_$n" }; $used[$k] = $true
    if ($n -gt 1) { Say "Two inputs are named $($s.Name); writing the second as $k" 'Yellow'; $s.Name = $k }
    $s | Add-Member SafeName $k
}
if ($vhdx.Count) {
    $me = New-Object Security.Principal.WindowsPrincipal ([Security.Principal.WindowsIdentity]::GetCurrent())
    if (!$me.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Mounting .vhdx evidence needs an elevated PowerShell. Run as Administrator, or extract the containers first.' }
}
Say "Found $($systems.Count) systems: $(($systems | ForEach-Object Name) -join ', ')"

# --- job sizing: about 1 GB per system plus head-room, never more jobs than CPU cores
$cores = [Environment]::ProcessorCount; $MaxThreads = 0; [void][int]::TryParse((Cfg 'max_threads'), [ref]$MaxThreads)
if ($MaxThreads -le 0) {
    $ram = 16; try { $ram = (Get-CimInstance Win32_ComputerSystem).TotalPhysicalMemory / 1GB } catch { Say 'Could not read installed memory, assuming 16 GB' }
    $MaxThreads = [math]::Max(1, [math]::Min($cores, [math]::Floor($ram / 3)))
}
$SleepTimer = 500; [void][int]::TryParse((Cfg 'sleep_timer' '500'), [ref]$SleepTimer)
$perHost = [math]::Max(1, [math]::Floor($cores / [math]::Min($MaxThreads, $systems.Count)))
Say "Up to $MaxThreads systems at once, $perHost log reader(s) per system"

# --- antivirus sweep over ALL dates, so it can help choose the incident start
$av = New-Object D2FAP.AvScan
if ($vhdx.Count) { Say 'Skipping initial AV search - .vhdx files are mounted one at a time. AV signatures still run per system.' }
else {
    Say 'Searching antivirus logs on all systems'
    $av.Run($base_path, $cores)
    foreach ($x in $av.Errors) { Say "AV sweep: $x" 'Yellow' }
    $av.Hits | Select-Object TIME, SYSTEM, PRODUCT, FILE, DETECTION | Export-Csv -LiteralPath (Join-Path $final_output 'all_av_detections.csv') -NoTypeInformation -Encoding UTF8
    Say "$($av.Hits.Count) antivirus detections, saved to all_av_detections.csv"
}

# --- incident window
if (Cfg 'incident_start_time') { $script:StartIncidentTime = (Get-Date (Cfg 'incident_start_time')).ToUniversalTime() }
else {
    if ($av.Hits.Count -and (Get-Command Out-GridView -ErrorAction Ignore)) { $av.Hits | Select-Object TIME, SYSTEM, PRODUCT, FILE, DETECTION | Out-GridView -Title 'Antivirus detections (UTC)' }
    Write-Host 'If you do not know when it started, review the antivirus detections. 7 days before the ransomware ran is a reasonable starting point.'
    $script:StartIncidentTime = Read-IncidentTime 'START'
}
if (Cfg 'incident_end_time') { $script:EndIncidentTime = (Get-Date (Cfg 'incident_end_time')).ToUniversalTime() } else { $script:EndIncidentTime = Read-IncidentTime 'END' }
if ($script:EndIncidentTime -le $script:StartIncidentTime) { throw 'The incident end time must be after the start time' }
Say "Incident window: $($script:StartIncidentTime.ToString('u')) to $($script:EndIncidentTime.ToString('u'))"

# --- indicators
if ($Config) { $accounts = Split-List (Cfg 'compromised_accounts') }
else { Write-Host "Accounts seen in malware detections (NOT added automatically): $($av.Users -join ', ')"; $accounts = Split-List (Read-Host -Prompt 'Comma separated list of accounts known to be compromised (blank for none)') }
if ($Config) { $comp_hosts = Split-List (Cfg 'bad_ip_hostnames') } else { $comp_hosts = Split-List (Read-Host -Prompt 'Comma separated list of IP addresses or computer names the threat actor worked FROM (blank for none)') }
$fnames = @("anydesk.exe","psexec.exe","netscan.exe","PSEXESVC.exe","launcher.bat","unlocker-setup.exe","gmer.exe","mimilsa.log","advanced_port_scanner.exe","PasswordFox64.exe","BulletsPassView64.exe","SniffPass64.exe","netpass64.exe","ChromePass64.exe","mailpv.exe","iepv.exe","rdpv.exe","VNCPassView.exe","WebBrowserPassView.exe","ProcessHacker.exe","7z.exe","system.sav","sam.sav","HHUPD.exe","ntds.lnk","SAM.lnk","BloodHound","ntds.dmp","ntds.zip","lsass.dmp","lsass.zip")
if ($Config) { $fnames += Split-List (Cfg 'bad_files') }
else { Write-Host "Already included: $($fnames -join ', ')"; $fnames += Split-List (Read-Host -Prompt 'Comma separated list of other file names used in the attack (blank for none)') }
if ((Cfg 'av_files_as_iocs' 'true') -ne 'false' -and $av.FileNames.Count) { Say "Adding $($av.FileNames.Count) file names from antivirus detections as indicators: $(($av.FileNames | Select-Object -First 40) -join ', ')"; $fnames += $av.FileNames }
$fnames = @($fnames | Where-Object { $_ -and $_.Length -gt 3 } | ForEach-Object { $_.ToLowerInvariant() } | Sort-Object -Unique)
$type_of_analysis = Cfg 'analysis_type'
while ($type_of_analysis -notin 'fuzzy', 'strict') {
    if ($Config) { $type_of_analysis = 'strict'; break }
    $type_of_analysis = Read-Host -Prompt 'Match indicator file names "strict" (whole file name) or "fuzzy" (anywhere in the path)'
}
$strict = $type_of_analysis -eq 'strict'

# indicators become ordinary signatures (Mode: 0 = substring, 1 = whole word, 2 = whole file name)
$exec = 'Security.evtx', 'Microsoft-Windows-Sysmon'
$withExt = @($fnames | Where-Object { $_ -like '*.*' }); $noExt = @($fnames | Where-Object { $_ -notlike '*.*' })
$builtin = @{ Source = 'Event Logs'; Provider = ''; All = $false; Exclude = @(); Fields = @{} }
[void]$sigs.Add($builtin + @{ Detection = 'Known Bad File Name'; Category = 'Execution'; Tags = 'Known Files'; Severity = 'High'; Ids = @(4688, 1, 8, 11, 12, 23, 24, 25, 26, 4697, 7045, 4698); FileNames = $exec + 'System.evtx'; Terms = $withExt; Mode = $(if ($strict) { 2 } else { 0 }) })
if ($noExt.Count) { [void]$sigs.Add($builtin + @{ Detection = 'Known Bad File Name'; Category = 'Execution'; Tags = 'Known Files'; Severity = 'High'; Ids = @(4688, 1, 8, 11, 12, 23, 24, 25, 26, 4697, 7045, 4698); FileNames = $exec + 'System.evtx'; Terms = $noExt; Mode = 0 }) }
$rdpLogs = 'Microsoft-Windows-TerminalServices-RDPClient', 'Microsoft-Windows-TerminalServices-LocalSessionManager', 'Microsoft-Windows-TerminalServices-RemoteConnectionManager'
if ($accounts.Count) { [void]$sigs.Add($builtin + @{ Detection = 'Known Compromised Account'; Category = 'Lateral Movement'; Tags = 'Compromised Accounts'; Severity = 'Medium'; Ids = @(4688, 1, 4648, 4697, 4698, 4720, 4722, 4724, 4728, 4732, 4756, 21, 22, 24, 25, 1149); FileNames = $exec + $rdpLogs; Terms = $accounts; Mode = 1 }) }
if ($comp_hosts.Count) { [void]$sigs.Add($builtin + @{ Detection = 'Known Compromised Host'; Category = 'Lateral Movement'; Tags = 'Compromised Systems,C2,Malware Domains'; Severity = 'High'; Ids = @(4688, 1, 3, 22, 4648, 5140, 5145, 5156, 21, 25, 1149, 1024, 1102); FileNames = $exec + $rdpLogs; Terms = $comp_hosts; Mode = 1 }) }

$brute = 20; [void][int]::TryParse((Cfg 'brute_force_threshold' '20'), [ref]$brute); if ($brute -lt 1) { $brute = 20 }
@{ Start = $script:StartIncidentTime; End = $script:EndIncidentTime; Strict = $strict; HashIt = ($HashIt -and $HashIt -ne 'false'); ThreadsPerHost = [int]$perHost; BruteForce = $brute
   DefaultTz = (Cfg 'default_timezone' 'Eastern Standard Time'); Accounts = $accounts; BadHosts = $comp_hosts; IocFiles = $fnames; MftDir = $mftdir; TimelineDir = $systimeline; Bhv = $Bhv; Sbe = $Sbe; Sigs = @($sigs)
} | Export-Clixml (Join-Path $script:work 'job.clixml') -Depth 6

# --- run the jobs. Only this script's own jobs are counted, started and removed.
Say 'Starting Artifact Analysis'
$running = New-Object Collections.ArrayList; $failed = New-Object Collections.ArrayList; $done = 0
function Complete-Jobs {
    foreach ($r in @($running | Where-Object { $_.Job.State -notin 'Running', 'NotStarted' })) {
        $running.Remove($r); $script:done++
        $log = Join-Path $script:work "$($r.Sys.SafeName).log"; if (Test-Path -LiteralPath $log) { Get-Content -LiteralPath $log | Out-File $script:scriptlog -Append -Encoding utf8 }
        $err = $null; try { [void](Receive-Job $r.Job -ErrorAction SilentlyContinue -ErrorVariable err) } catch { $err = $_ }
        if (!(Test-Path -LiteralPath (Join-Path $script:work "$($r.Sys.SafeName).result.clixml"))) { [void]$failed.Add($r.Sys.Name); Say "$($r.Sys.Name) FAILED: $($r.Job.State) $err" 'Red' }
        else { Say "$($r.Sys.Name) finished in $([math]::Round(((Get-Date) - $r.Started).TotalSeconds)) s ($($script:done) of $($systems.Count))" 'Green' }
        Remove-Job $r.Job -Force
        if ($r.Sys.Vhdx) { try { [void](Dismount-DiskImage -ImagePath $r.Sys.Path) } catch { Say "Could not dismount $($r.Sys.Path)" 'Yellow' } }
    }
    if ($running.Count) { Write-Progress -Activity 'Parsing Artifact Data' -Status "$($script:done) of $($systems.Count) systems finished" -CurrentOperation (($running | ForEach-Object { $_.Sys.Name }) -join ', ') -PercentComplete ($script:done / $systems.Count * 100) }
}
try {
    foreach ($s in $systems) {
        while ($running.Count -ge $MaxThreads) { Complete-Jobs; if ($running.Count -ge $MaxThreads) { Start-Sleep -Milliseconds $SleepTimer } }
        $folder = $s.Path
        if ($s.Vhdx) {
            try {
                [void](Mount-DiskImage -ImagePath $s.Path -Access ReadOnly)
                $letter = $null; for ($i = 0; $i -lt 20 -and !$letter; $i++) { $letter = (Get-DiskImage -ImagePath $s.Path | Get-Disk | Get-Partition | Get-Volume | Where-Object DriveLetter | Select-Object -First 1).DriveLetter; if (!$letter) { Start-Sleep -Milliseconds 500 } }
                if (!$letter) { throw 'no drive letter was assigned' }
                $folder = "$($letter):\"
            }
            catch { Say "$($s.Name) FAILED to mount: $($_.Exception.Message)" 'Red'; [void]$failed.Add($s.Name); $script:done++; try { [void](Dismount-DiskImage -ImagePath $s.Path) } catch { }; continue }
        }
        [void]$running.Add([pscustomobject]@{ Sys = $s; Started = Get-Date; Job = (Start-Job -ScriptBlock $scriptBlock_process_host -ArgumentList $script:work, $folder, $s.Name, $s.SafeName -Name "D2FAP_$($s.SafeName)") })
        Complete-Jobs
    }
    while ($running.Count) { Complete-Jobs; if ($running.Count) { Start-Sleep -Milliseconds $SleepTimer } }
}
finally {
    foreach ($r in @($running)) { Stop-Job $r.Job -ErrorAction SilentlyContinue; Remove-Job $r.Job -Force -ErrorAction SilentlyContinue; if ($r.Sys.Vhdx) { try { [void](Dismount-DiskImage -ImagePath $r.Sys.Path) } catch { } } }
    Write-Progress -Activity 'Parsing Artifact Data' -Completed
}

# --- combine
Say 'Combining system timelines'
$results = @(Get-ChildItem $script:work -Filter *.result.clixml | Sort-Object Name | ForEach-Object { Import-Clixml $_.FullName })
$csvs = [string[]]@(Get-ChildItem $systimeline -Filter *.csv | ForEach-Object FullName)
$counts = [D2FAP.Merge]::Run($csvs, (Join-Path $final_output 'complete_incident_timeline.csv'), (Join-Path $final_output 'priority_findings.csv'), (Join-Path $final_output 'file_system_actvity.csv'))
$rank = @{ Critical = 5; High = 4; Medium = 3; Low = 2; Info = 1 }
$stats = @($results | ForEach-Object { $_.Stats }); $coverage = @($results | ForEach-Object { $_.Coverage }); $rdp = @($results | ForEach-Object { $_.Rdp }); $logons = @($results | ForEach-Object { $_.Logons })
$stats | Sort-Object @{ e = { $rank[$_.Severity] }; Descending = $true }, First | Select-Object Severity, System, Detection, Category, Count, First, Last, Example | Export-Csv (Join-Path $final_output 'detection_summary.csv') -NoTypeInformation -Encoding UTF8
$rdp | Sort-Object First | Select-Object System, Direction, Remote, User, Count, First, Last, Evidence | Export-Csv (Join-Path $final_output 'rdp_connections.csv') -NoTypeInformation -Encoding UTF8
$logons | Sort-Object First | Select-Object System, User, LogonType, SourceIP, Workstation, Result, Count, First, Last | Export-Csv (Join-Path $final_output 'logon_summary.csv') -NoTypeInformation -Encoding UTF8
$coverage | Sort-Object System, Artifact, File | Select-Object System, Artifact, File, Records, Hits, Errors, Status | Export-Csv (Join-Path $final_output 'evidence_coverage.csv') -NoTypeInformation -Encoding UTF8
Write-Report (Join-Path $final_output 'triage_report.html') $results $stats $coverage $rdp $brute $counts @($failed)

Write-Host ''
Write-Host 'Systems with outbound RDP activity during the incident' -ForegroundColor Cyan
$out = @($rdp | Where-Object Direction -eq 'Outbound' | Group-Object System | ForEach-Object { [pscustomobject]@{ System = $_.Name; Connections = ($_.Group | Measure-Object Count -Sum).Sum; Targets = (@($_.Group | ForEach-Object Remote | Select-Object -Unique) -join ', ') } } | Sort-Object Connections -Descending)
if ($out.Count) { $out | Format-Table -AutoSize -Wrap | Out-String -Width 180 | Write-Host } else { Write-Host 'None found' }
Write-Host 'Top findings' -ForegroundColor Cyan
$stats | Where-Object { $rank[$_.Severity] -ge 4 } | Sort-Object @{ e = { $rank[$_.Severity] }; Descending = $true }, First | Select-Object -First 15 Severity, System, First, Count, Detection | Format-Table -AutoSize | Out-String -Width 180 | Write-Host
$gaps = @($coverage | Where-Object { $_.Status -match '^(ERROR|SKIPPED)' }); if ($gaps.Count) { Say "$($gaps.Count) artifacts could not be read - see evidence_coverage.csv before concluding something did not happen" 'Yellow' }
Remove-Item -LiteralPath $script:work -Recurse -Force -ErrorAction SilentlyContinue
Say "FINISHED in $([math]::Round($RunTimer.Elapsed.TotalMinutes, 1)) minutes: $('{0:N0}' -f $counts[0]) rows, $('{0:N0}' -f $counts[1]) critical/high. Start with $(Join-Path $final_output 'triage_report.html')" 'Green'
if ($failed.Count) { Say "Systems that FAILED: $($failed -join ', ')" 'Red' }
#endregion
