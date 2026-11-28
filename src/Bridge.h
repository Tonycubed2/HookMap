#pragma once
#include "Common.h"

namespace hm
{
    // SKSE-Bridge (Aboda7m, Nexus 198900) hosts "legacy" SKSE plugins that SKSE itself refuses on Skyrim 1.7:
    // SKSE loads SKSE-Bridge.dll, which loads every DLL in Data\SKSE\Plugins\Legacy\ itself and translates its
    // Address Library IDs. Facts below are from the SKSE-Bridge source (src/main.cpp, src/util.cpp, src/patchaudit.cpp).
    inline constexpr const wchar_t* kBridgeDll = L"SKSE-Bridge.dll";
    inline constexpr const wchar_t* kBridgeIni = L"LegacyHost.ini";

    // LegacyHost.ini [General]
    struct BridgeConfig
    {
        bool         found = false;            // ini file read
        bool         dryRun = false;           // dry_run=1: inspect and log only, load nothing
        std::wstring legacyDir = L"Data\\SKSE\\Plugins\\Legacy";  // as written (relative to the game folder or absolute)
        std::vector<std::wstring> plugins;     // empty = every *.dll in legacy_dir (plugins=*)
        bool Includes(const std::wstring& dllName) const;
        // Path of legacy_dir below a Data-style root ("SKSE\Plugins\Legacy"), or empty when legacy_dir is absolute
        // or not under Data.
        std::wstring SubDirUnderData() const;
    };
    BridgeConfig ReadBridgeConfig(const std::wstring& iniPath);

    // What SKSE-Bridge.log says about one hosted DLL.
    struct BridgeHosted
    {
        std::string file;            // AutoReading.dll
        std::string target;          // "built for 1.6.1170.0, game 1.7.104.0 -> TRANSLATED (...)"
        std::string outcome;         // "loaded", "SKSEPlugin_Load returned false", "crashed in SKSEPlugin_Load (0xC0000005)",
                                     // "skipped: ...", "dry run: not loaded", "" (no result line)
        std::string status;          // ok / warn / bad
        std::vector<std::string> errors;  // "ERROR:" / "SKIP:" lines
        int  patchOk = 0, patchWarned = 0, patchBlocked = 0;
        bool patchSummary = false;
        int  rttiIncompatible = 0;   // RTTI: INCOMPATIBLE VTABLE lines
        int  faults = 0;             // [fault] first-chance exception lines naming this DLL
        bool translated = false;
        std::string Summary() const; // one plain-English line
    };

    struct BridgeLog
    {
        bool         found = false;
        std::wstring path;
        FILETIME     written{};
        std::string  version;        // "0.7.3"
        bool         dryRun = false;
        std::string  preflight;      // "ok" or "FAILED: ..."
        std::map<std::string, BridgeHosted> hosted;  // lower file name -> entry, in no particular order
        std::vector<std::string> order;              // lower file names in log order
        const BridgeHosted* Find(const std::wstring& dllName) const;
    };
    // Documents\My Games\Skyrim Special Edition[ GOG]\SKSE\SKSE-Bridge.log (the newest of the two).
    std::wstring BridgeLogPath();
    BridgeLog ReadBridgeLog(const std::wstring& path);

    // "SKSE-Bridge hosts it: ..." text for a DLL SKSE-Bridge loaded or will load. skseText is HookMap's verdict on
    // what SKSE itself would do with the DLL (may be empty).
    std::string BridgeHostedText(const BridgeHosted* h, const std::string& skseStatus, const std::string& skseText, bool lastRun);
    std::string BridgeHostedStatus(const BridgeHosted* h);
}
