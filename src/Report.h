#pragma once
#include "Common.h"

namespace hm
{
    // Everything in the report is UTF-8 so it round-trips through JSON for --diff.

    enum Severity
    {
        kInfo = 0,
        kLow = 1,
        kMedium = 2,
        kHigh = 3
    };
    const char* SeverityName(int s);

    struct ModuleRec
    {
        std::string name, path, physPath, source, category;
        std::string base;  // hex
        uint32_t    size = 0;
        bool        windows = false;
        bool        allowlisted = false;
        std::string allowNote;

        std::string fileVersion, productName, company;
        std::string linker, toolset, crt, built, pdb;
        std::string clibFlavor, clibConfidence, clibEvidence;
        std::vector<std::string> features;

        bool        skseVersionExport = false, skseQueryExport = false, skseLoadExport = false;
        std::string pluginName, pluginAuthor, pluginVersion;
        std::string compat, compatStatus;  // ok / warn / bad / ""

        std::vector<std::string> exceptionApis;
        std::string skseLog;
        std::string scanNote;
        int patchesOwned = 0;
        int patchesInside = 0;
        int orphanStubs = 0;
    };

    struct PatchRec
    {
        int         id = 0;
        std::string inModule;
        uint64_t    rva = 0;
        uint32_t    len = 0;
        std::string kind;       // call, jmp, vptr, iat, bytes, ...
        std::string kindNote;   // e.g. "jcc -> jmp", "+3 pad"
        std::string origBytes, newBytes;
        std::string target;     // "Foo.dll+0x1234" / "private 0x..." / ""
        std::string owner;      // module name, "" when unknown
        std::string ownerHow;   // direct / via trampoline / via thunk (inferred) / byte pattern (inferred) / unknown
        std::vector<std::string> chain;
        std::string chainStatus;
        std::vector<std::string> victims;
        std::vector<std::string> otherRefs;
        // Evidence for a clobber/overlap: the earlier hook's trampoline that nothing reaches any more.
        std::string stubAt;        // "Victim.dll trampoline at 0x... (private memory)"
        std::string stubMatched;   // the original bytes found in it
        std::string stubReturns;   // where it jumps back to
        std::string evidenceKind;  // "clobber" / "overlap"
        std::string location;   // ID / name / vtable slot / export
        std::vector<std::string> origAsm;  // instructions the patch touched, as they are in the file on disk
        std::vector<std::string> newAsm;   // the same bytes as they are in memory now
        std::string Key() const;
    };

    struct ConflictRec
    {
        int         severity = kInfo;
        bool        expected = false;
        std::string category;   // clobber, shared-site, same-function, cross-module, veh, compat, iat, skse-log, orphan
        std::string title;
        std::string detail;
        std::vector<std::string> modules;
        std::vector<int>         patches;
        std::string key;
    };

    // One danger gauge (static CRT, TLS, near memory, hooks).
    struct GaugeRec
    {
        std::string id;      // crt / tls / near / hooks
        std::string name;
        std::string level;   // green / yellow / red / gray (not measured)
        std::string value;   // headline number
        std::string detail;  // plain-English explanation
        std::string advice;  // what to do about it
        std::vector<std::string> items;
    };

    struct HealthRec
    {
        bool        scanned = false;
        std::string overall;   // worst gauge level
        std::string windows;   // "Windows 11 build 26100"
        std::vector<GaugeRec> gauges;
    };

    struct Report
    {
        std::string tool = kToolName, toolVersion = kToolVersion;
        std::string generated, gameVersion, gameExe, processInfo;
        std::string addrLib, names, mo2, skseLogFile, baseline;
        bool        shared = false;
        std::vector<std::string> notes;
        std::vector<ModuleRec>   modules;
        std::vector<PatchRec>    patches;
        std::vector<ConflictRec> conflicts;
        HealthRec                health;
    };

    // Pre-launch check: will SKSE load each plugin DLL? (Game not running; reads the files MO2 or the game folder provides.)
    struct DllCheckRec
    {
        std::string dll, source, path;
        std::string status;     // ok / warn / bad / "" (not an SKSE plugin)
        std::string text;       // why
        std::string builtFor, linked, pluginName, pluginVersion, author;
        std::vector<std::string> hiddenCopies;  // other mods that also ship this DLL and lose the conflict
    };

    struct DllCheckReport
    {
        std::string tool = kToolName, toolVersion = kToolVersion;
        std::string generated, game, gameDir, skse, addrLib, mo2, profile;
        bool        shared = false;
        std::vector<std::string> problems;   // setup-level problems (missing SKSE, missing Address Library...)
        std::vector<std::string> notes;
        std::vector<DllCheckRec> dlls;
    };
    std::string DllCheckHtml(const DllCheckReport& r);
    void SanitizeDllCheck(DllCheckReport& r, const std::vector<std::pair<std::wstring, std::wstring>>& replacements);

    // Output
    std::string ToJson(const Report& r);
    bool FromJson(const std::string& text, Report& r, std::string& err);
    std::string ToHtml(const Report& r);
    std::string DiffHtml(const Report& before, const Report& after, const std::string& beforeName, const std::string& afterName);

    // --share: scrub user names / machine name / personal folder prefixes from every string.
    void Sanitize(Report& r, const std::vector<std::pair<std::wstring, std::wstring>>& replacements);
}
