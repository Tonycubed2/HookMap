#pragma once
#include "Common.h"
#include "PEImage.h"

namespace hm
{
    // SKSE's plugin version export (AE-style plugins), as declared in skse64/PluginAPI.h.
#pragma pack(push, 4)
    struct PluginVersionData
    {
        uint32_t dataVersion;
        uint32_t pluginVersion;
        char     name[256];
        char     author[256];
        char     supportEmail[252];
        uint32_t versionIndependenceEx;
        uint32_t versionIndependence;
        uint32_t compatibleVersions[16];
        uint32_t seVersionRequired;
    };
#pragma pack(pop)
    static_assert(sizeof(PluginVersionData) == 848, "SKSE PluginVersionData layout");

    // versionIndependence / versionIndependenceEx flags
    inline constexpr uint32_t kVI_AddressLibraryPostAE = 1u << 0;
    inline constexpr uint32_t kVI_Signatures = 1u << 1;
    inline constexpr uint32_t kVI_StructsPost629 = 1u << 2;
    inline constexpr uint32_t kVIEx_NoStructUse = 1u << 0;
    inline constexpr uint32_t kVIEx_AddressLibraryV5 = 1u << 1;

    // SKSE 2.3.1+ refuses an Address Library plugin without the V5 flag whose PE link time falls in this range
    // ("must be recompiled for new address library"). Values copied from skse64/PluginManager.cpp.
    inline constexpr uint32_t kOldAddrLibBuildFrom = 520128000;   // 1986-06-28, "the founding of Bethesda"
    inline constexpr uint32_t kOldAddrLibBuildUntil = 1748217600;  // 2025-05-26 00:00 UTC

    // SKSE's MAKE_EXE_VERSION_EX packing. d is the store type for game runtimes (0 Steam, 1 GOG, 2 Epic).
    uint32_t PackVersion(unsigned a, unsigned b, unsigned c, unsigned d);
    std::string UnpackVersion(uint32_t v);   // "1.6.1170.0"
    std::string RuntimeText(uint32_t v);     // "1.6.1170" or "1.6.1170 (GOG)"

    struct FileVer
    {
        unsigned    v[4]{};
        bool        ok = false;
        std::string text, product, company;
    };
    FileVer GetFileVer(const std::wstring& path);

    // GOG's SkyrimSE.exe imports Galaxy64.dll; SKSE's loader uses the same test.
    bool IsGogExe(const std::wstring& exePath);

    // skse64_1_6_1170.dll is stamped 0.2.2.6 for SKSE 2.2.6. Returns PackVersion(2,2,6,0), or 0 if unreadable.
    uint32_t SkseCoreVersion(const std::wstring& coreDllPath);

    // What SKSE reads from a plugin DLL before deciding to load it.
    struct SkseDll
    {
        bool              is64 = true;
        bool              hasVersion = false, hasQuery = false, hasLoad = false;
        bool              versionRead = false;
        PluginVersionData vd{};
        uint32_t          buildTime = 0;   // PE header TimeDateStamp (what SKSE calls the build time)
    };
    void ReadSkseDll(const PEImage& pe, SkseDll& out);

    // The game and SKSE the DLL will meet.
    struct SkseEnv
    {
        uint32_t    runtime = 0;    // PackVersion(1,6,1170, store type)
        uint32_t    skse = 0;       // PackVersion(2,3,1,0); 0 = unknown
        bool        vr = false;
        int         addrLib = -1;   // Address Library .bin for this game version present: 1 yes, 0 no, -1 unknown
        std::string addrLibName;    // versionlib-1-6-1170-0.bin
    };

    struct SkseVerdict
    {
        std::string status;   // "ok", "warn", "bad", or "" (not an SKSE plugin)
        std::string text;     // plain-English reason
        std::string builtFor; // "Address Library (new 1.7 format)", "1.6.1170", ...
    };

    // Mirrors SKSE's own load decision (PluginManager::CheckPluginCompatibility in SKSE 2.3.1,
    // SKSEPlugin_Query handshake for SE 1.5.97 and VR).
    SkseVerdict JudgeSksePlugin(const SkseDll& d, const SkseEnv& env);

    // What skse64.log says happened to one plugin. SKSE writes, per plugin:
    //   loading plugin "<name>"
    //   ...anything the plugin or SKSE logs while SKSEPlugin_Load runs...
    //   plugin <file>.dll (<ver> <name> <ver>) loaded correctly (handle N)   | reported as incompatible ... | disabled, ...
    struct SkseLogEntry
    {
        std::string file, name;               // AnimationLedgeBlockNG.dll, AnimationLedgeBlockNG
        std::string result;                   // "loaded correctly", "reported as incompatible during load", "disabled, ...",
                                              // "couldn't load ...", "" (no result line: the load never finished)
        std::vector<std::string> problems;    // lines with fail/error/exception/unsupported/... logged during its load
        bool Failed() const { return !result.empty() && result != "loaded correctly"; }
    };

    struct SkseLogData
    {
        bool         found = false;
        std::wstring path;
        FILETIME     written{};
        uint32_t     runtime = 0;             // packed game version from the first line (01064920 = 1.6.1170)
        std::string  skseVersion;             // 2.2.6
        std::vector<SkseLogEntry> entries;
        // By DLL file name, else by plugin name (SKSEPlugin_Version name or file stem).
        const SkseLogEntry* Find(const std::string& file, const std::string& pluginName) const;
    };

    // The newest skse64.log (Steam or GOG folder) or sksevr.log.
    std::wstring SkseLogPath(bool vr);
    SkseLogData ReadSkseLogFile(const std::wstring& path);
}
