#include "SkseRules.h"

#include <winver.h>

namespace hm
{
    uint32_t PackVersion(unsigned a, unsigned b, unsigned c, unsigned d)
    {
        return ((a & 0xFF) << 24) | ((b & 0xFF) << 16) | ((c & 0xFFF) << 4) | (d & 0xF);
    }

    std::string UnpackVersion(uint32_t v)
    {
        char buf[64];
        snprintf(buf, sizeof(buf), "%u.%u.%u.%u", v >> 24, (v >> 16) & 0xFF, (v >> 4) & 0xFFF, v & 0xF);
        return buf;
    }

    std::string RuntimeText(uint32_t v)
    {
        if (!v) return "unknown";
        char buf[64];
        snprintf(buf, sizeof(buf), "%u.%u.%u", v >> 24, (v >> 16) & 0xFF, (v >> 4) & 0xFFF);
        std::string s = buf;
        if ((v & 0xF) == 1) s += " (GOG)";
        else if ((v & 0xF) == 2) s += " (Epic)";
        return s;
    }

    FileVer GetFileVer(const std::wstring& path)
    {
        FileVer fv;
        DWORD h = 0;
        DWORD sz = GetFileVersionInfoSizeW(path.c_str(), &h);
        if (!sz) return fv;
        std::vector<BYTE> b(sz);
        if (!GetFileVersionInfoW(path.c_str(), 0, sz, b.data())) return fv;
        VS_FIXEDFILEINFO* ffi = nullptr;
        UINT len = 0;
        if (VerQueryValueW(b.data(), L"\\", (LPVOID*)&ffi, &len) && ffi) {
            fv.v[0] = HIWORD(ffi->dwFileVersionMS);
            fv.v[1] = LOWORD(ffi->dwFileVersionMS);
            fv.v[2] = HIWORD(ffi->dwFileVersionLS);
            fv.v[3] = LOWORD(ffi->dwFileVersionLS);
            fv.ok = true;
            char buf[64];
            snprintf(buf, sizeof(buf), "%u.%u.%u.%u", fv.v[0], fv.v[1], fv.v[2], fv.v[3]);
            fv.text = buf;
        }
        struct LangCp
        {
            WORD lang, cp;
        }* lc = nullptr;
        if (VerQueryValueW(b.data(), L"\\VarFileInfo\\Translation", (LPVOID*)&lc, &len) && lc && len >= 4) {
            auto query = [&](const wchar_t* key) -> std::string {
                wchar_t q[128];
                swprintf(q, 128, L"\\StringFileInfo\\%04x%04x\\%s", lc->lang, lc->cp, key);
                wchar_t* val = nullptr;
                UINT vl = 0;
                if (VerQueryValueW(b.data(), q, (LPVOID*)&val, &vl) && val && vl) return W2U(std::wstring(val, wcsnlen(val, vl)));
                return {};
            };
            fv.product = query(L"ProductName");
            fv.company = query(L"CompanyName");
            // Skyrim VR's numeric version field says 1.0.0.0; its FileVersion string has the real 1.4.15.0.
            std::string sv = query(L"FileVersion");
            unsigned a = 0, b = 0, c = 0, d = 0;
            if ((!fv.ok || (fv.v[0] == 1 && fv.v[1] == 0 && fv.v[2] == 0 && fv.v[3] == 0)) &&
                sscanf(sv.c_str(), "%u.%u.%u.%u", &a, &b, &c, &d) == 4 && (a || b || c || d)) {
                fv.v[0] = a, fv.v[1] = b, fv.v[2] = c, fv.v[3] = d;
                fv.ok = true;
                char buf[64];
                snprintf(buf, sizeof(buf), "%u.%u.%u.%u", a, b, c, d);
                fv.text = buf;
            }
        }
        return fv;
    }

    bool IsGogExe(const std::wstring& exePath)
    {
        // The import table is never encrypted (the Steam DRM wrapper only encrypts code), so a byte search
        // for the import name is enough and avoids mapping a 60 MB exe.
        std::vector<uint8_t> b;
        if (!ReadFileBytes(exePath, b)) return false;
        static const char kName[] = "galaxy64.dll";
        const size_t n = sizeof(kName) - 1;
        for (size_t i = 0; i + n <= b.size(); ++i) {
            if ((b[i] | 0x20) != 'g') continue;
            size_t k = 0;
            while (k < n && (char)tolower(b[i + k]) == kName[k]) ++k;
            if (k == n) return true;
        }
        return false;
    }

    uint32_t SkseCoreVersion(const std::wstring& coreDllPath)
    {
        FileVer fv = GetFileVer(coreDllPath);
        if (!fv.ok) return 0;
        return fv.v[0] == 0 ? PackVersion(fv.v[1], fv.v[2], fv.v[3], 0) : PackVersion(fv.v[0], fv.v[1], fv.v[2], fv.v[3]);
    }

    void ReadSkseDll(const PEImage& pe, SkseDll& out)
    {
        out.is64 = pe.machine == IMAGE_FILE_MACHINE_AMD64;
        out.buildTime = pe.timeDateStamp;
        out.hasQuery = pe.HasExport("SKSEPlugin_Query");
        out.hasLoad = pe.HasExport("SKSEPlugin_Load");
        out.hasVersion = pe.HasExport("SKSEPlugin_Version");
        if (out.hasVersion && pe.Read(pe.ExportRva("SKSEPlugin_Version"), out.vd)) {
            out.vd.name[255] = out.vd.author[255] = out.vd.supportEmail[251] = 0;
            out.versionRead = true;
        }
    }

    namespace
    {
        std::string DateUtc(uint32_t t)
        {
            if (!t) return "unknown date";
            time_t tt = (time_t)t;
            tm g{};
            gmtime_s(&g, &tt);
            char buf[32];
            strftime(buf, sizeof(buf), "%Y-%m-%d", &g);
            return buf;
        }

        std::string SkseText(uint32_t v)
        {
            return std::to_string(v >> 24) + "." + std::to_string((v >> 16) & 0xFF) + "." + std::to_string((v >> 4) & 0xFFF);
        }

        std::string ListRuntimes(const PluginVersionData& vd)
        {
            // Skips duplicates and entries that aren't game versions (some plugins fill the list with 1.0.0).
            std::string s;
            std::vector<uint32_t> seen;
            for (auto cv : vd.compatibleVersions) {
                if (!cv) break;
                if (((cv >> 4) & 0xFFF) == 0 || std::find(seen.begin(), seen.end(), cv) != seen.end()) continue;
                seen.push_back(cv);
                s += (s.empty() ? "" : ", ") + RuntimeText(cv);
            }
            return s;
        }
    }

    SkseVerdict JudgeSksePlugin(const SkseDll& d, const SkseEnv& env)
    {
        SkseVerdict v;
        const std::string gv = RuntimeText(env.runtime);
        const bool anyExport = d.hasVersion || d.hasQuery || d.hasLoad;
        if (!anyExport) {
            v.text = "Not an SKSE plugin (a helper DLL another plugin uses). SKSE skips it.";
            return v;
        }
        if (!d.is64) {
            v.status = "bad";
            v.text = "32-bit DLL (Skyrim LE). 64-bit Skyrim can't load it.";
            return v;
        }

        if (d.versionRead) {
            if (d.vd.versionIndependence & kVI_AddressLibraryPostAE)
                v.builtFor = std::string("Address Library") + ((d.vd.versionIndependenceEx & kVIEx_AddressLibraryV5) ? " (new 1.7 format)" : "");
            if (d.vd.versionIndependence & kVI_Signatures) v.builtFor += std::string(v.builtFor.empty() ? "" : "; ") + "signature scanning";
            if (std::string l = ListRuntimes(d.vd); !l.empty()) v.builtFor += (v.builtFor.empty() ? "" : "; ") + l;
        }
        if (v.builtFor.empty() && d.hasQuery && !d.hasVersion) v.builtFor = "SE 1.5.97 style (SKSEPlugin_Query)";

        // ---- SE 1.5.x and VR: SKSE calls SKSEPlugin_Query and the DLL decides for itself.
        const bool queryStyle = env.vr || (env.runtime && env.runtime < PackVersion(1, 6, 0, 0));
        if (queryStyle) {
            const char* skse = env.vr ? "SKSE VR" : "SKSE for SE 1.5.97";
            if (d.hasQuery && d.hasLoad) {
                v.status = "ok";
                v.text = std::string(skse) + " will load it. The DLL checks the game version itself when SKSE asks it, so if it "
                                             "still doesn't run, its own log or skse64.log says why.";
            } else {
                v.status = "bad";
                v.text = std::string(skse) + " won't load it: it has no SKSEPlugin_Query, so it's an AE-only build (1.6+). "
                                             "Get the " + (env.vr ? "VR" : "SE 1.5.97") + " version of this mod.";
            }
            return v;
        }

        // ---- AE 1.6+ / 1.7: SKSE reads SKSEPlugin_Version. Same checks, same order as SKSE 2.3.1.
        if (!d.hasVersion) {
            v.status = "bad";
            v.text = d.hasQuery ? "SKSE won't load it (\"no version data\"): it's a Skyrim SE 1.5.97 build. Get the AE / 1.6+ "
                                  "version of this mod."
                                : "SKSE won't load it (\"no version data\"): it has no SKSEPlugin_Version export.";
            return v;
        }
        if (!d.versionRead) {
            v.status = "warn";
            v.text = "The SKSEPlugin_Version data couldn't be read from the file, so HookMap can't tell whether SKSE will load it.";
            return v;
        }
        const auto& vd = d.vd;
        if (!vd.dataVersion) {
            v.status = "bad";
            v.text = "SKSE won't load it (\"bad version data\"): its version block is empty.";
            return v;
        }
        if (!vd.name[0]) {
            v.status = "bad";
            v.text = "SKSE won't load it (\"no name specified\"): its version block has no plugin name.";
            return v;
        }
        const uint32_t known = kVI_AddressLibraryPostAE | kVI_Signatures | kVI_StructsPost629;
        if (vd.versionIndependence & ~known) {
            v.status = "bad";
            v.text = "SKSE won't load it (\"unsupported version independence method\"): it was built for a newer SKSE than "
                     "this one understands. Update SKSE.";
            return v;
        }

        bool independent = (vd.versionIndependence & (kVI_AddressLibraryPostAE | kVI_Signatures)) != 0;
        bool needsRecompile = false;
        bool readsOldFormat = false;
        if (vd.versionIndependence & kVI_AddressLibraryPostAE) {
            if (env.addrLib == 0) {
                v.status = "bad";
                v.text = "SKSE won't load it (\"address library needs to be updated\"): " + env.addrLibName +
                         " is missing. Install Address Library for SKSE Plugins for " + gv + ".";
                return v;
            }
            if (!(vd.versionIndependenceEx & kVIEx_AddressLibraryV5) && d.buildTime >= kOldAddrLibBuildFrom &&
                d.buildTime < kOldAddrLibBuildUntil) {
                // SKSE 2.3.1 added this check. Unknown SKSE: 1.7.104 needs 2.3.1+, 1.7.99 shipped with 2.3.0.
                bool ruleActive = env.skse ? env.skse >= PackVersion(2, 3, 1, 0) : env.runtime >= PackVersion(1, 7, 104, 0);
                if (ruleActive) {
                    needsRecompile = true;
                    independent = false;
                } else if (env.runtime >= PackVersion(1, 7, 99, 0)) {
                    readsOldFormat = true;
                }
            }
        }

        if (independent && env.runtime >= PackVersion(1, 6, 629, 0) && !(vd.versionIndependence & kVI_StructsPost629) &&
            !(vd.versionIndependenceEx & kVIEx_NoStructUse)) {
            v.status = "bad";
            v.text = "SKSE won't load it (\"only compatible with versions earlier than 1.6.629\"): it was built for old game "
                     "versions. Get the current version of this mod.";
            return v;
        }

        bool listed = false;
        for (auto cv : vd.compatibleVersions) {
            if (!cv) break;
            if (cv == env.runtime) listed = true;
        }
        if (!independent && !listed) {
            v.status = "bad";
            if (needsRecompile)
                v.text = "SKSE won't load it (\"must be recompiled for new address library\"): it was built " + DateUtc(d.buildTime) +
                         " for the old Address Library format, which changed in Skyrim 1.7.99. It needs an update from the "
                         "mod author.";
            else {
                std::string l = ListRuntimes(vd);
                v.text = "SKSE won't load it (\"incompatible with current version of the game\"): built only for " +
                         (l.empty() ? std::string("no game versions") : l) + ", and you run " + gv + ".";
            }
            return v;
        }

        if (vd.seVersionRequired && env.skse && vd.seVersionRequired > env.skse) {
            v.status = "bad";
            v.text = "SKSE won't load it (\"requires newer script extender\"): it needs SKSE " + SkseText(vd.seVersionRequired) +
                     " and you have " + SkseText(env.skse) + ".";
            return v;
        }

        if (readsOldFormat && !listed) {
            v.status = "bad";
            v.text = "SKSE 2.3.0 loads it, but it was built " + DateUtc(d.buildTime) + " for the old Address Library format, "
                     "which changed in Skyrim 1.7.99, so it reads the new file wrong. It needs an update from the mod author "
                     "(SKSE 2.3.1 refuses it outright).";
            return v;
        }

        v.status = "ok";
        if (listed) v.text = "SKSE will load it: built for " + gv + ".";
        else if (vd.versionIndependence & kVI_AddressLibraryPostAE)
            v.text = "SKSE will load it: uses Address Library" +
                     std::string(env.addrLib == 1 ? " (" + env.addrLibName + " is installed)." : ".");
        else v.text = "SKSE will load it: finds game code by signature scanning.";
        return v;
    }

    // ------------------------------------------------------------ skse64.log

    std::wstring SkseLogPath(bool vr)
    {
        std::wstring docs = DocumentsDir() + L"\\My Games\\";
        if (vr) return docs + L"Skyrim VR\\SKSE\\sksevr.log";
        std::wstring best;
        FILETIME bestT{};
        for (auto sub : { L"Skyrim Special Edition", L"Skyrim Special Edition GOG" }) {
            std::wstring p = docs + sub + L"\\SKSE\\skse64.log";
            if (auto t = FileWriteTime(p))
                if (best.empty() || CompareFileTime(&*t, &bestT) > 0) best = p, bestT = *t;
        }
        return best.empty() ? docs + L"Skyrim Special Edition\\SKSE\\skse64.log" : best;
    }

    const SkseLogEntry* SkseLogData::Find(const std::string& file, const std::string& pluginName) const
    {
        std::string f = LowerA(file), n = LowerA(pluginName);
        std::string stem = f.size() > 4 ? f.substr(0, f.size() - 4) : f;
        const SkseLogEntry* byName = nullptr;
        for (auto& e : entries) {
            if (!e.file.empty() && LowerA(e.file) == f) return &e;
            std::string en = LowerA(e.name);
            if (!byName && e.file.empty() && (en == n || en == stem)) byName = &e;
        }
        return byName;
    }

    SkseLogData ReadSkseLogFile(const std::wstring& path)
    {
        SkseLogData d;
        d.path = path;
        std::string text;
        if (path.empty() || !ReadFileText(path, text)) return d;
        d.found = true;
        if (auto t = FileWriteTime(path)) d.written = *t;

        static const char* kBad[] = { "fail", "error", "exception", "unsupported", "unable", "couldn't", "could not", "cannot",
                                      "can't", "missing", "not found", "incompatible", "mismatch", "abort" };
        SkseLogEntry* cur = nullptr;
        auto close = [&](const std::string& file, const std::string& result) {
            if (!cur) {
                d.entries.push_back({});
                cur = &d.entries.back();
            }
            cur->file = file;
            cur->result = result;
            cur = nullptr;
        };

        size_t pos = 0;
        bool first = true;
        while (pos < text.size()) {
            size_t nl = text.find('\n', pos);
            std::string line = Trim(text.substr(pos, nl == std::string::npos ? std::string::npos : nl - pos));
            pos = nl == std::string::npos ? text.size() : nl + 1;
            if (line.empty()) continue;
            std::string low = LowerA(line);

            if (first) {
                first = false;
                // SKSE64 runtime: initialize (version = 2.2.6 01064920 01DD809C0FC66ED9, ...)
                size_t v = low.find("version = ");
                if (v != std::string::npos) {
                    char ver[32]{};
                    unsigned rt = 0;
                    if (sscanf(line.c_str() + v + 10, "%31s %x", ver, &rt) == 2) {
                        d.skseVersion = ver;
                        d.runtime = rt;
                    }
                }
                continue;
            }
            if (low.rfind("checking plugin ", 0) == 0) continue;
            if (low.rfind("loading plugin \"", 0) == 0) {
                if (cur) cur = nullptr;  // previous load never finished
                d.entries.push_back({});
                cur = &d.entries.back();
                std::string n = line.substr(16);
                if (!n.empty() && n.back() == '"') n.pop_back();
                cur->name = n;
                continue;
            }
            // plugin X.dll (...) loaded correctly / reported as incompatible / disabled, ...;  couldn't load plugin X.dll
            size_t dll = low.find(".dll");
            bool resultLine = dll != std::string::npos && (low.rfind("plugin ", 0) == 0 || low.rfind("couldn't load plugin", 0) == 0);
            if (resultLine) {
                size_t start = low.rfind("couldn't load plugin", 0) == 0 ? 21 : 7;
                std::string file = line.substr(start, dll + 4 - start);
                if (size_t s = file.find_last_of("\\/"); s != std::string::npos) file = file.substr(s + 1);
                std::string result;
                if (low.find("loaded correctly") != std::string::npos) result = "loaded correctly";
                else if (low.find("reported as incompatible") != std::string::npos) result = "reported as incompatible during load";
                else if (size_t ds = low.find("disabled"); ds != std::string::npos) result = line.substr(ds);
                else if (start == 21) result = "couldn't load" + line.substr(dll + 4);
                else continue;  // "plugin X.dll ..." info line
                if (cur && start == 21) cur = nullptr;
                if (!cur) {
                    // result for a plugin with no open "loading plugin" block (refused before loading)
                    d.entries.push_back({});
                    cur = &d.entries.back();
                }
                close(file, result);
                continue;
            }
            if (!cur) continue;
            if (low.rfind("registering plugin listener", 0) == 0 || low.find("bytes from") != std::string::npos ||
                low.rfind("dispatch", 0) == 0 || low.rfind("sending message", 0) == 0)
                continue;
            for (auto k : kBad)
                if (low.find(k) != std::string::npos) {
                    if (cur->problems.size() < 5) cur->problems.push_back(line);
                    break;
                }
        }
        return d;
    }
}
