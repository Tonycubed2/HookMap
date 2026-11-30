#include "DllCheck.h"

#include "Bridge.h"
#include "PEImage.h"
#include "Process.h"
#include "SkseRules.h"

namespace hm
{
    namespace
    {
        // ------------------------------------------------------------ MO2 ini (QSettings format)

        using IniData = std::map<std::string, std::map<std::string, std::wstring>>;  // lower section -> lower key -> value

        std::wstring QtUnescape(const std::string& raw)
        {
            std::string s = Trim(raw);
            if (s.rfind("@ByteArray(", 0) == 0 && s.size() >= 12 && s.back() == ')') s = s.substr(11, s.size() - 12);
            else if (s.size() >= 2 && s.front() == '"' && s.back() == '"') s = s.substr(1, s.size() - 2);
            std::wstring out;
            std::wstring w = U2W(s);
            for (size_t i = 0; i < w.size(); ++i) {
                if (w[i] != L'\\' || i + 1 >= w.size()) {
                    out += w[i];
                    continue;
                }
                wchar_t n = w[i + 1];
                if (n == L'x') {
                    size_t j = i + 2;
                    unsigned v = 0;
                    int digits = 0;
                    while (j < w.size() && digits < 4 && iswxdigit(w[j])) {
                        v = v * 16 + (unsigned)(iswdigit(w[j]) ? w[j] - L'0' : (towlower(w[j]) - L'a' + 10));
                        ++j, ++digits;
                    }
                    if (digits) {
                        out += (wchar_t)v;
                        i = j - 1;
                        continue;
                    }
                }
                out += n;  // \\ -> \, \" -> ", anything else -> itself
                ++i;
            }
            return out;
        }

        IniData ReadIni(const std::wstring& path)
        {
            IniData d;
            std::string text;
            if (!ReadFileText(path, text)) return d;
            if (text.size() >= 3 && (uint8_t)text[0] == 0xEF && (uint8_t)text[1] == 0xBB && (uint8_t)text[2] == 0xBF) text.erase(0, 3);
            std::string section;
            size_t pos = 0;
            while (pos < text.size()) {
                size_t nl = text.find('\n', pos);
                std::string line = Trim(text.substr(pos, nl == std::string::npos ? std::string::npos : nl - pos));
                pos = nl == std::string::npos ? text.size() : nl + 1;
                if (line.empty() || line[0] == ';' || line[0] == '#') continue;
                if (line.front() == '[' && line.back() == ']') {
                    section = LowerA(line.substr(1, line.size() - 2));
                    continue;
                }
                size_t eq = line.find('=');
                if (eq == std::string::npos) continue;
                d[section][LowerA(Trim(line.substr(0, eq)))] = QtUnescape(line.substr(eq + 1));
            }
            return d;
        }

        std::wstring IniGet(const IniData& d, const char* section, const char* key)
        {
            auto s = d.find(section);
            if (s == d.end()) return {};
            auto k = s->second.find(key);
            return k == s->second.end() ? std::wstring() : k->second;
        }

        std::wstring NormPath(std::wstring p)
        {
            std::replace(p.begin(), p.end(), L'/', L'\\');
            while (p.size() > 3 && (p.back() == L'\\')) p.pop_back();
            return p;
        }

        std::wstring RegString(HKEY root, const wchar_t* key, const wchar_t* value)
        {
            wchar_t buf[1024];
            DWORD sz = sizeof(buf);
            if (RegGetValueW(root, key, value, RRF_RT_REG_SZ | RRF_RT_REG_EXPAND_SZ, nullptr, buf, &sz) != ERROR_SUCCESS) return {};
            return NormPath(buf);
        }

        bool IsSkyrimSeOrVr(const std::wstring& gameName)
        {
            // MO2 calls Skyrim LE just "Skyrim"; that's 32-bit and out of scope.
            return IContains(gameName, L"Skyrim") && !IEquals(gameName, L"Skyrim");
        }

        // ------------------------------------------------------------ finding MO2 and the game

        struct Mo2Setup
        {
            std::wstring ini, base, gameName, gameDir, modsDir, overwriteDir, profilesDir, profile;
            std::vector<std::wstring> others;  // other Skyrim instances that weren't picked
        };

        bool LoadMo2(const std::wstring& iniPath, Mo2Setup& m)
        {
            if (!FileExists(iniPath)) return false;
            IniData d = ReadIni(iniPath);
            m.ini = iniPath;
            std::wstring instDir = DirOf(iniPath);
            m.gameName = IniGet(d, "general", "gamename");
            m.gameDir = NormPath(IniGet(d, "general", "gamepath"));
            m.profile = IniGet(d, "general", "selected_profile");
            std::wstring base = IniGet(d, "settings", "base_directory");
            m.base = base.empty() ? instDir : NormPath(base);
            auto dirSetting = [&](const char* key, const wchar_t* def) {
                std::wstring v = IniGet(d, "settings", key);
                if (v.empty()) return m.base + L"\\" + def;
                size_t p = IFind(v, L"%BASE_DIR%");
                if (p != std::wstring::npos) v.replace(p, 10, m.base);
                return NormPath(v);
            };
            m.modsDir = dirSetting("mod_directory", L"mods");
            m.overwriteDir = dirSetting("overwrite_directory", L"overwrite");
            m.profilesDir = dirSetting("profiles_directory", L"profiles");
            if (m.profile.empty()) m.profile = L"Default";
            return !m.gameDir.empty();
        }

        std::vector<std::wstring> GlobalInstanceInis()
        {
            std::vector<std::wstring> out;
            std::wstring root = EnvVar(L"LOCALAPPDATA") + L"\\ModOrganizer";
            std::error_code ec;
            for (auto it = std::filesystem::directory_iterator(root, ec); !ec && it != std::filesystem::directory_iterator(); it.increment(ec))
                if (it->is_directory(ec) && FileExists(it->path().wstring() + L"\\ModOrganizer.ini"))
                    out.push_back(it->path().wstring() + L"\\ModOrganizer.ini");
            return out;
        }

        // Picks the MO2 instance: --mo2, then a running MO2, then HookMap's own folder, then MO2's current instance,
        // then the most recently used Skyrim instance.
        bool FindMo2(const Options& opt, Mo2Setup& m, std::vector<std::string>& notes)
        {
            std::vector<std::wstring> cands;
            auto addDir = [&](const std::wstring& dir) {
                if (!dir.empty()) cands.push_back(NormPath(dir) + L"\\ModOrganizer.ini");
            };
            if (!opt.mo2.empty()) {
                if (FileExists(opt.mo2) && !DirExists(opt.mo2)) cands.push_back(opt.mo2);
                else addDir(opt.mo2);
            }
            std::wstring current = RegString(HKEY_CURRENT_USER, L"Software\\Mod Organizer Team\\Mod Organizer", L"CurrentInstance");
            for (auto& pi : FindProcesses({ L"ModOrganizer.exe" })) {
                HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pi.pid);
                if (!h) continue;
                wchar_t buf[MAX_PATH * 2];
                DWORD n = (DWORD)std::size(buf);
                if (QueryFullProcessImageNameW(h, 0, buf, &n)) {
                    std::wstring dir = DirOf(std::wstring(buf, n));
                    if (FileExists(dir + L"\\ModOrganizer.ini")) addDir(dir);  // portable instance
                    else if (!current.empty()) addDir(EnvVar(L"LOCALAPPDATA") + L"\\ModOrganizer\\" + current);
                }
                CloseHandle(h);
            }
            for (std::wstring dir = DirOf(SelfExePath()); dir.size() > 3; dir = DirOf(dir)) {
                addDir(dir);
                if (cands.size() > 12) break;
            }
            if (!current.empty()) addDir(EnvVar(L"LOCALAPPDATA") + L"\\ModOrganizer\\" + current);

            for (size_t i = 0; i < cands.size(); ++i) {
                Mo2Setup t;
                if (!LoadMo2(cands[i], t)) continue;
                if (i > 0 || opt.mo2.empty())
                    if (!IsSkyrimSeOrVr(t.gameName)) continue;
                m = t;
                return true;
            }

            // Last resort: every global instance for Skyrim SE/VR, most recently used first.
            std::vector<std::pair<FILETIME, Mo2Setup>> found;
            for (auto& ini : GlobalInstanceInis()) {
                Mo2Setup t;
                if (!LoadMo2(ini, t) || !IsSkyrimSeOrVr(t.gameName)) continue;
                FILETIME ft{};
                if (auto w = FileWriteTime(ini)) ft = *w;
                found.push_back({ ft, t });
            }
            if (found.empty()) return false;
            std::sort(found.begin(), found.end(), [](auto& a, auto& b) { return CompareFileTime(&a.first, &b.first) > 0; });
            m = found.front().second;
            for (size_t i = 1; i < found.size(); ++i) m.others.push_back(DirOf(found[i].second.ini));
            if (!m.others.empty()) {
                std::string o;
                for (auto& x : m.others) o += (o.empty() ? "" : ", ") + W2U(FileNameOf(x));
                notes.push_back("Several MO2 instances for Skyrim found; checked the most recently used one (" + W2U(FileNameOf(DirOf(m.ini))) +
                                "). Others: " + o + ". To check another, run HookMap with --mo2 \"<instance folder>\".");
            }
            return true;
        }

        std::wstring FindGameDirNoMo2(const Options& opt)
        {
            if (!opt.game.empty()) return NormPath(opt.game);
            for (auto key : { L"SOFTWARE\\WOW6432Node\\Bethesda Softworks\\Skyrim Special Edition",
                     L"SOFTWARE\\WOW6432Node\\Bethesda Softworks\\Skyrim VR" }) {
                std::wstring p = RegString(HKEY_LOCAL_MACHINE, key, L"installed path");
                if (!p.empty() && (FileExists(p + L"\\SkyrimSE.exe") || FileExists(p + L"\\SkyrimVR.exe"))) return p;
            }
            return {};
        }

        // ------------------------------------------------------------ the game's view of Data\SKSE\Plugins

        struct VFile
        {
            std::wstring path;
            std::string  source;
            std::vector<std::string> hidden;  // sources this copy wins over
        };

        void AddLayer(std::map<std::wstring, VFile>& files, const std::wstring& root, const std::string& source,
            const std::wstring& sub = L"SKSE\\Plugins")
        {
            std::wstring dir = sub.empty() ? root : root + L"\\" + sub;
            if (!DirExists(dir)) return;
            std::error_code ec;
            for (auto it = std::filesystem::directory_iterator(dir, ec); !ec && it != std::filesystem::directory_iterator(); it.increment(ec)) {
                if (!it->is_regular_file(ec)) continue;
                std::wstring name = it->path().filename().wstring();
                std::wstring low = Lower(name);
                bool dll = low.size() > 4 && low.compare(low.size() - 4, 4, L".dll") == 0;
                bool lib = IStartsWith(low, L"versionlib-") || IStartsWith(low, L"version-");
                if (!dll && !lib) continue;
                auto& f = files[low];
                if (!f.path.empty()) f.hidden.push_back(f.source);
                f.path = it->path().wstring();
                f.source = source;
            }
        }

        std::vector<std::wstring> EnabledModsLowToHigh(const Mo2Setup& m, std::vector<std::string>& notes)
        {
            std::vector<std::wstring> mods;
            std::string text;
            std::wstring list = m.profilesDir + L"\\" + m.profile + L"\\modlist.txt";
            if (!ReadFileText(list, text)) {
                notes.push_back("Couldn't read the MO2 mod list (" + W2U(list) + "); only the game's own Data folder was checked.");
                return mods;
            }
            size_t pos = 0;
            while (pos < text.size()) {
                size_t nl = text.find('\n', pos);
                std::string line = Trim(text.substr(pos, nl == std::string::npos ? std::string::npos : nl - pos));
                pos = nl == std::string::npos ? text.size() : nl + 1;
                if (line.size() < 2 || line[0] != '+') continue;  // '-' disabled, '*' unmanaged (DLC), '#' comment
                mods.push_back(U2W(line.substr(1)));
            }
            std::reverse(mods.begin(), mods.end());  // modlist.txt lists highest priority first
            return mods;
        }

        // ------------------------------------------------------------ reading one DLL

        DllCheckRec CheckOne(const std::wstring& name, const VFile& f, const SkseEnv& env)
        {
            DllCheckRec rec;
            rec.dll = W2U(name);
            rec.source = f.source;
            rec.path = W2U(f.path);
            rec.hiddenCopies = f.hidden;

            std::vector<uint8_t> file;
            if (!ReadFileBytes(f.path, file)) {
                rec.status = "warn";
                rec.text = "Couldn't read the file (locked or no access).";
                return rec;
            }
            SkseDll d;
            // 32-bit DLLs: the loader below only takes 64-bit images, so read the machine field directly.
            if (file.size() > 0x40 && file[0] == 'M' && file[1] == 'Z') {
                uint32_t lfanew = 0;
                std::memcpy(&lfanew, file.data() + 0x3C, 4);
                if ((uint64_t)lfanew + 6 <= file.size()) {
                    uint16_t machine = 0;
                    std::memcpy(&machine, file.data() + lfanew + 4, 2);
                    if (machine == IMAGE_FILE_MACHINE_I386) {
                        d.is64 = false;
                        d.hasLoad = true;  // treat as a plugin so the verdict explains it
                        SkseVerdict v = JudgeSksePlugin(d, env);
                        rec.status = v.status;
                        rec.text = v.text;
                        return rec;
                    }
                }
            }
            std::vector<uint8_t> img;
            std::string err;
            PEImage pe;
            if (!LoadBytesAsImage(file, 0, img, err) || !pe.Parse(img.data(), img.size(), 0)) {
                rec.status = "bad";
                rec.text = "Not a valid 64-bit DLL (" + (err.empty() ? std::string("unreadable headers") : err) + "). Windows can't load it.";
                return rec;
            }
            ReadSkseDll(pe, d);
            SkseVerdict v = JudgeSksePlugin(d, env);
            rec.status = v.status;
            rec.text = v.text;
            rec.builtFor = v.builtFor;
            if (d.buildTime) rec.linked = UnixToUtcString(d.buildTime);
            if (d.versionRead) {
                rec.pluginName = d.vd.name;
                rec.author = d.vd.author;
                rec.pluginVersion = UnpackVersion(d.vd.pluginVersion);
            }
            return rec;
        }

        // ------------------------------------------------------------ skse64.log from the last run
        // HookMap's verdict is a prediction from SKSE's load rules. skse64.log is what actually happened last time:
        // a plugin can pass every rule and still fail inside SKSEPlugin_Load (for example its CommonLib can't use
        // this game's Address Library), and SKSE only shows that in the log.
        void ApplySkseLog(const SkseEnv& env, DllCheckReport& r)
        {
            SkseLogData log = ReadSkseLogFile(SkseLogPath(env.vr));
            const char* logName = env.vr ? "sksevr.log" : "skse64.log";
            if (!log.found) {
                r.notes.push_back(std::string(logName) + " wasn't found, so there are no results from a previous launch.");
                return;
            }
            const std::string when = FileTimeToLocalString(log.written);
            if (log.runtime && env.runtime && (log.runtime & ~0xFu) != (env.runtime & ~0xFu)) {
                r.notes.push_back(std::string(logName) + " (" + when + ") is from game version " + RuntimeText(log.runtime) +
                                  ", not " + RuntimeText(env.runtime) + ", so its load results were not used.");
                return;
            }
            r.notes.push_back(std::string("\"Last run\" results come from ") + logName + " (" + when + ", SKSE " +
                              (log.skseVersion.empty() ? std::string("?") : log.skseVersion) + ").");
            for (auto& d : r.dlls) {
                if (d.status.empty()) continue;
                const SkseLogEntry* e = log.Find(d.dll, d.pluginName);
                if (!e) continue;
                if (auto t = FileWriteTime(U2W(d.path)); t && CompareFileTime(&*t, &log.written) > 0) continue;  // changed since
                std::string probs;
                for (auto& p : e->problems) probs += (probs.empty() ? "" : " | ") + p;
                if (e->Failed()) {
                    d.status = "bad";
                    d.text += " Last run, " + std::string(logName) + ": " + e->result + (probs.empty() ? "" : " (" + probs + ")") + ".";
                } else if (e->result.empty()) {
                    d.status = "bad";
                    d.text += " Last run, " + std::string(logName) + ": SKSE started loading it but logged no result" +
                              (probs.empty() ? std::string(".") : ": " + probs + ".") + " The plugin likely stopped inside its own start-up.";
                } else if (!probs.empty()) {
                    if (d.status == "ok") d.status = "warn";
                    d.text += " Last run, " + std::string(logName) + ": SKSE loaded it, but this was logged while it started: " + probs + ".";
                } else if (d.status == "bad") {
                    d.status = "warn";
                    d.text += " However, " + std::string(logName) + " from the last run says it loaded correctly.";
                }
            }
        }

        // ------------------------------------------------------------ SKSE-Bridge (legacy plugin host)
        // SKSE doesn't scan sub-folders of SKSE\Plugins. SKSE-Bridge.dll (an ordinary SKSE plugin) loads every DLL in
        // Data\SKSE\Plugins\Legacy\ itself (LegacyHost.ini [General] legacy_dir / plugins / dry_run) and translates its
        // Address Library IDs, so DLLs that SKSE refuses on 1.7 can still run.
        void CheckBridge(const std::vector<std::pair<std::wstring, std::string>>& layers, const std::map<std::wstring, VFile>& files,
            const SkseEnv& env, DllCheckReport& r)
        {
            std::wstring ini;
            for (auto& [root, source] : layers)
                if (FileExists(root + L"\\SKSE\\Plugins\\" + kBridgeIni)) ini = root + L"\\SKSE\\Plugins\\" + kBridgeIni;
            BridgeConfig cfg = ReadBridgeConfig(ini);
            std::wstring sub = cfg.found ? cfg.SubDirUnderData() : L"SKSE\\Plugins\\Legacy";

            std::map<std::wstring, VFile> legacy;
            if (!sub.empty())
                for (auto& [root, source] : layers) AddLayer(legacy, root, source, sub);
            else {
                // absolute, or relative to the game folder but outside Data (SKSE-Bridge's absolute() in main.cpp)
                std::wstring dir = cfg.legacyDir;
                std::replace(dir.begin(), dir.end(), L'/', L'\\');
                bool isAbs = dir.size() > 1 && (dir[1] == L':' || (dir[0] == L'\\' && dir[1] == L'\\'));
                if (!isAbs && !layers.empty()) dir = DirOf(layers.front().first) + L"\\" + dir;
                AddLayer(legacy, NormPath(dir), "legacy_dir", L"");
            }

            const bool present = files.count(Lower(kBridgeDll)) != 0;
            std::string bridgeStatus;
            for (auto& d : r.dlls)
                if (IEquals(U2W(d.dll), kBridgeDll)) bridgeStatus = d.status;
            const bool bridgeOk = present && bridgeStatus == "ok";

            BridgeLog lastLog = present ? ReadBridgeLog(BridgeLogPath()) : BridgeLog{};
            if (present) {
                std::string n = "SKSE-Bridge is installed: it loads the DLLs in " + (sub.empty() ? W2U(cfg.legacyDir) : W2U(sub)) +
                                " itself (SKSE doesn't scan that folder) and translates their Address Library IDs. Those DLLs are listed "
                                "as \"Legacy\\<name>\".";
                if (lastLog.found) n += " Their load results are from SKSE-Bridge.log of the last run (" + FileTimeToLocalString(lastLog.written) + ").";
                else n += " SKSE-Bridge.log wasn't found (" + W2U(lastLog.path) + "), so there are no load results yet.";
                if (!cfg.found) n += " LegacyHost.ini wasn't found; SKSE-Bridge's defaults are assumed.";
                r.notes.push_back(n);
            }

            const std::wstring folder = sub.empty() ? FileNameOf(NormPath(cfg.legacyDir)) : FileNameOf(sub);
            for (auto& [low, f] : legacy) {
                if (low.size() < 4 || low.compare(low.size() - 4, 4, L".dll") != 0) continue;
                std::wstring name = FileNameOf(f.path);
                DllCheckRec rec = CheckOne(name, f, env);
                const std::string skseStatus = rec.status, skseText = rec.text;
                rec.dll = W2U(folder + L"\\" + name);
                rec.source += " (" + W2U(folder) + " folder)";
                if (skseStatus.empty()) {
                    rec.text = "No SKSE exports, so SKSE-Bridge doesn't host it (\"no SKSEPlugin_Load export\"). A hosted plugin may load it itself.";
                } else if (!present) {
                    rec.status = "bad";
                    rec.text = "Nothing loads it: SKSE doesn't scan the " + W2U(folder) + " folder, only SKSE-Bridge loads DLLs from there, and "
                               "SKSE-Bridge.dll isn't installed. Install SKSE-Bridge, or move the DLL up into SKSE\\Plugins.";
                } else if (!bridgeOk) {
                    rec.status = "bad";
                    rec.text = "SKSE-Bridge would host it, but SKSE won't load SKSE-Bridge.dll itself (see its row), so nothing loads it.";
                } else if (!cfg.Includes(name)) {
                    rec.status = "warn";
                    rec.text = "SKSE-Bridge skips it: it's in the " + W2U(folder) + " folder but not in the plugins= list in LegacyHost.ini.";
                } else if (cfg.dryRun) {
                    rec.status = "warn";
                    rec.text = "SKSE-Bridge only inspects it: LegacyHost.ini has dry_run=1, so it isn't loaded.";
                } else {
                    const BridgeHosted* h = lastLog.found ? lastLog.Find(name) : nullptr;
                    rec.text = BridgeHostedText(h, skseStatus, skseText, true);
                    rec.status = h ? h->status : "ok";
                }
                if (!skseStatus.empty() && files.count(low)) {
                    rec.text += " A copy is also in SKSE\\Plugins itself, where SKSE handles it separately: if SKSE loads that copy too, "
                                "the plugin runs twice.";
                    if (rec.status == "ok") rec.status = "warn";
                }
                r.dlls.push_back(std::move(rec));
            }

            // DLLs SKSE refuses for the game version: SKSE-Bridge exists for exactly these.
            if (bridgeOk)
                for (auto& d : r.dlls)
                    if (d.status == "bad" && d.dll.find('\\') == std::string::npos &&
                        (d.text.find("must be recompiled for new address library") != std::string::npos ||
                         d.text.find("incompatible with current version of the game") != std::string::npos))
                        d.text += " SKSE-Bridge is installed: moving this DLL into SKSE\\Plugins\\" + W2U(folder) +
                                  " lets SKSE-Bridge try to host it (check SKSE-Bridge.log after a launch).";
        }

        int Rank(const std::string& s)
        {
            if (s == "bad") return 0;
            if (s == "warn") return 1;
            if (s == "ok") return 2;
            return 3;
        }
    }

    bool RunDllCheck(const Options& opt, DllCheckReport& r, std::vector<std::pair<std::wstring, std::wstring>>& repl)
    {
        r.generated = NowLocalString();

        // ---- where is everything
        Mo2Setup mo2;
        bool haveMo2 = (opt.game.empty() || !opt.mo2.empty()) && FindMo2(opt, mo2, r.notes);
        std::wstring gameDir = !opt.game.empty() ? NormPath(opt.game) : (haveMo2 ? mo2.gameDir : FindGameDirNoMo2(opt));
        if (gameDir.empty() || !DirExists(gameDir)) {
            r.problems.push_back("Couldn't find Skyrim. Run HookMap with --game \"<your Skyrim Special Edition folder>\" "
                                 "(or --mo2 \"<your MO2 folder>\").");
            return false;
        }
        r.gameDir = W2U(gameDir);
        if (haveMo2) {
            r.mo2 = W2U(DirOf(mo2.ini));
            r.profile = W2U(mo2.profile);
        } else {
            r.mo2 = "not used (checked the game's Data folder only)";
        }

        // ---- game version
        bool vr = !FileExists(gameDir + L"\\SkyrimSE.exe") && FileExists(gameDir + L"\\SkyrimVR.exe");
        std::wstring exe = gameDir + (vr ? L"\\SkyrimVR.exe" : L"\\SkyrimSE.exe");
        FileVer fv = GetFileVer(exe);
        if (!fv.ok) {
            r.problems.push_back("Couldn't read the game version from " + W2U(exe) + ".");
            return false;
        }
        bool gog = IsGogExe(exe);
        SkseEnv env;
        env.vr = vr;
        env.runtime = PackVersion(fv.v[0], fv.v[1], fv.v[2], gog ? 1 : 0);
        r.game = std::string(vr ? "Skyrim VR " : "Skyrim ") + RuntimeText(env.runtime);
        const bool ae = !vr && env.runtime >= PackVersion(1, 6, 0, 0);

        // ---- SKSE core in the game folder
        {
            const wchar_t* prefix = vr ? L"sksevr_" : L"skse64_";
            wchar_t want[64];
            swprintf(want, 64, L"%ls%u_%u_%u.dll", prefix, fv.v[0], fv.v[1], fv.v[2]);
            std::wstring core = gameDir + L"\\" + want;
            if (FileExists(core)) {
                env.skse = SkseCoreVersion(core);
                r.skse = env.skse ? (std::to_string(env.skse >> 24) + "." + std::to_string((env.skse >> 16) & 0xFF) + "." +
                                     std::to_string((env.skse >> 4) & 0xFFF) + " (" + W2U(want) + ")")
                                  : W2U(want) + " (version unreadable)";
            } else {
                std::string others;
                std::error_code ec;
                for (auto it = std::filesystem::directory_iterator(gameDir, ec); !ec && it != std::filesystem::directory_iterator(); it.increment(ec)) {
                    std::wstring n = it->path().filename().wstring();
                    if (IStartsWith(n, prefix) && n.size() > 7 && iswdigit(n[7])) others += (others.empty() ? "" : ", ") + W2U(n);
                }
                r.skse = "not found";
                if (others.empty())
                    r.problems.push_back("SKSE is not installed in the game folder: " + W2U(want) + " is missing. Without it no "
                                         "SKSE plugin loads.");
                else
                    r.problems.push_back("SKSE in the game folder is for a different game version (" + others + "), but the game is " +
                                         RuntimeText(env.runtime) + ". Install the SKSE build for " + RuntimeText(env.runtime) +
                                         ": " + W2U(want) + " is missing, so no SKSE plugin loads.");
            }
        }

        // ---- the files the game will see (Data folder, then MO2 mods low to high priority, then Overwrite)
        std::vector<std::pair<std::wstring, std::string>> layers;
        layers.push_back({ gameDir + L"\\Data", "Game Data folder" });
        if (haveMo2) {
            for (auto& mod : EnabledModsLowToHigh(mo2, r.notes)) layers.push_back({ mo2.modsDir + L"\\" + mod, "MO2 mod: " + W2U(mod) });
            layers.push_back({ mo2.overwriteDir, "MO2 Overwrite" });
        }
        std::map<std::wstring, VFile> files;
        for (auto& [root, source] : layers) AddLayer(files, root, source);

        // ---- Address Library for this game version
        {
            wchar_t lib[96];
            if (vr) swprintf(lib, 96, L"version-%u-%u-%u-0.csv", fv.v[0], fv.v[1], fv.v[2]);
            else if (ae) swprintf(lib, 96, L"versionlib-%u-%u-%u-0.bin", fv.v[0], fv.v[1], fv.v[2]);
            else swprintf(lib, 96, L"version-%u-%u-%u-0.bin", fv.v[0], fv.v[1], fv.v[2]);
            env.addrLibName = W2U(lib);
            auto it = files.find(Lower(lib));
            bool have = it != files.end();
            if (ae) env.addrLib = have ? 1 : 0;  // SKSE itself only enforces this on AE
            r.addrLib = have ? env.addrLibName + " — from " + it->second.source : env.addrLibName + " — missing";
            if (!have)
                r.problems.push_back(std::string("Address Library for ") + RuntimeText(env.runtime) + " is missing (" + env.addrLibName + "). " +
                                     (ae ? "SKSE refuses every plugin that uses it." : "Plugins that use it fail when they start.") +
                                     " Install Address Library for SKSE Plugins for your game version.");
        }

        // ---- judge every DLL
        for (auto& [low, f] : files) {
            if (low.size() < 4 || low.compare(low.size() - 4, 4, L".dll") != 0) continue;
            r.dlls.push_back(CheckOne(FileNameOf(f.path), f, env));
        }
        ApplySkseLog(env, r);
        CheckBridge(layers, files, env, r);

        std::stable_sort(r.dlls.begin(), r.dlls.end(), [](const DllCheckRec& a, const DllCheckRec& b) {
            if (Rank(a.status) != Rank(b.status)) return Rank(a.status) < Rank(b.status);
            return LowerA(a.dll) < LowerA(b.dll);
        });

        r.notes.push_back("Checks follow SKSE 2.3.1's own rules (PluginManager.cpp): version data, Address Library format and build "
                          "date, post-1.6.629 layout flag, listed game versions, and required SKSE version. \"Will load\" means SKSE "
                          "accepts the DLL; the plugin can still refuse itself or fail later.");
        r.notes.push_back("A DLL shipped by several mods: the copy shown is the one the game sees (the highest-priority mod in MO2). "
                          "\"Hides\" lists the mods whose copies lose.");

        // --share replacements: longest/specific first
        if (haveMo2) {
            repl.push_back({ mo2.base, L"<MO2>" });
            repl.push_back({ DirOf(mo2.ini), L"<MO2>" });
        }
        repl.push_back({ gameDir, L"<Game>" });
        std::wstring profile = EnvVar(L"USERPROFILE");
        if (!profile.empty()) repl.push_back({ profile, L"%USERPROFILE%" });
        std::wstring user = UserName();
        if (user.size() >= 3) repl.push_back({ user, L"<user>" });
        std::wstring pc = ComputerName();
        if (pc.size() >= 3) repl.push_back({ pc, L"<pc>" });
        return true;
    }

    void PrintDllCheck(const DllCheckReport& r)
    {
        int bad = 0, warn = 0, ok = 0;
        for (auto& d : r.dlls) {
            if (d.status == "bad") ++bad;
            else if (d.status == "warn") ++warn;
            else if (d.status == "ok") ++ok;
        }
        printf("\nGame:  %s\n", r.game.c_str());
        printf("SKSE:  %s\n", r.skse.c_str());
        if (!r.profile.empty()) printf("MO2 profile: %s\n", r.profile.c_str());
        for (auto& p : r.problems) printf("\nPROBLEM: %s\n", p.c_str());
        printf("\nSKSE plugins: %d will load, %d won't load, %d to check.\n", ok, bad, warn);
        for (auto& d : r.dlls) {
            if (d.status != "bad" && d.status != "warn") continue;
            printf("  %s %s  (%s)\n      %s\n", d.status == "bad" ? "WON'T LOAD" : "CHECK     ", d.dll.c_str(), d.source.c_str(), d.text.c_str());
        }
    }
}
