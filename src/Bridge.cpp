#include "Bridge.h"

namespace hm
{
    namespace
    {
        std::wstring TrimW(std::wstring s)
        {
            while (!s.empty() && iswspace(s.front())) s.erase(s.begin());
            while (!s.empty() && iswspace(s.back())) s.pop_back();
            return s;
        }

        std::wstring IniString(const std::wstring& ini, const wchar_t* sec, const wchar_t* key, const wchar_t* def)
        {
            wchar_t buf[4096];
            GetPrivateProfileStringW(sec, key, def, buf, (DWORD)std::size(buf), ini.c_str());
            return TrimW(buf);
        }

        // Strips "[2026-11-28 11:35:01.123] [t1234] " from an SKSE-Bridge.log line.
        std::string StripPrefix(const std::string& line)
        {
            size_t p = 0;
            for (int i = 0; i < 2; ++i) {
                if (p < line.size() && line[p] == '[') {
                    size_t e = line.find("] ", p);
                    if (e == std::string::npos) break;
                    p = e + 2;
                }
            }
            return line.substr(p);
        }

        bool StartsWith(const std::string& s, const char* prefix)
        {
            return s.rfind(prefix, 0) == 0;
        }

        std::string FileNameA(const std::string& path)
        {
            size_t s = path.find_last_of("\\/");
            return s == std::string::npos ? path : path.substr(s + 1);
        }
    }

    bool BridgeConfig::Includes(const std::wstring& dllName) const
    {
        if (plugins.empty()) return true;
        for (auto& p : plugins)
            if (IEquals(p, dllName)) return true;
        return false;
    }

    std::wstring BridgeConfig::SubDirUnderData() const
    {
        std::wstring d = legacyDir;
        std::replace(d.begin(), d.end(), L'/', L'\\');
        while (!d.empty() && d.back() == L'\\') d.pop_back();
        if (d.size() > 1 && (d[1] == L':' || (d[0] == L'\\' && d[1] == L'\\'))) return {};  // absolute
        if (!IStartsWith(d, L"Data\\")) return {};
        return d.substr(5);
    }

    BridgeConfig ReadBridgeConfig(const std::wstring& iniPath)
    {
        // Same keys and defaults as SKSE-Bridge's read_config (src/main.cpp).
        BridgeConfig c;
        if (iniPath.empty() || !FileExists(iniPath)) return c;
        c.found = true;
        c.dryRun = GetPrivateProfileIntW(L"General", L"dry_run", 0, iniPath.c_str()) != 0;
        c.legacyDir = IniString(iniPath, L"General", L"legacy_dir", L"Data\\SKSE\\Plugins\\Legacy");
        std::wstring list = IniString(iniPath, L"General", L"plugins", L"*");
        size_t pos = 0;
        while (pos <= list.size()) {
            size_t sep = list.find_first_of(L",;", pos);
            std::wstring item = TrimW(list.substr(pos, sep == std::wstring::npos ? std::wstring::npos : sep - pos));
            pos = sep == std::wstring::npos ? list.size() + 1 : sep + 1;
            if (!item.empty() && item != L"*") c.plugins.push_back(FileNameOf(item));
        }
        return c;
    }

    std::wstring BridgeLogPath()
    {
        // SKSE-Bridge writes to the Steam folder unless only the GOG one exists (src/util.cpp log_dir).
        std::wstring root = DocumentsDir() + L"\\My Games\\";
        std::wstring steam = root + L"Skyrim Special Edition\\SKSE\\SKSE-Bridge.log";
        std::wstring gog = root + L"Skyrim Special Edition GOG\\SKSE\\SKSE-Bridge.log";
        auto ts = FileWriteTime(steam), tg = FileWriteTime(gog);
        if (ts && tg) return CompareFileTime(&*ts, &*tg) >= 0 ? steam : gog;
        if (tg) return gog;
        return steam;
    }

    const BridgeHosted* BridgeLog::Find(const std::wstring& dllName) const
    {
        auto it = hosted.find(LowerA(W2U(dllName)));
        return it == hosted.end() ? nullptr : &it->second;
    }

    BridgeLog ReadBridgeLog(const std::wstring& path)
    {
        BridgeLog log;
        log.path = path;
        std::string text;
        if (!ReadFileText(path, text)) return log;
        log.found = true;
        if (auto t = FileWriteTime(path)) log.written = *t;

        BridgeHosted* cur = nullptr;
        size_t pos = 0;
        while (pos < text.size()) {
            size_t nl = text.find('\n', pos);
            std::string raw = text.substr(pos, nl == std::string::npos ? std::string::npos : nl - pos);
            pos = nl == std::string::npos ? text.size() : nl + 1;
            while (!raw.empty() && (raw.back() == '\r' || raw.back() == '\n')) raw.pop_back();
            std::string line = StripPrefix(raw);
            std::string t = Trim(line);

            if (StartsWith(t, "SKSE-Bridge ") && t.find("(legacy plugin host)") != std::string::npos) {
                log.version = Trim(t.substr(12, t.find(" (legacy") - 12));
                continue;
            }
            if (StartsWith(t, "config: dry_run=")) {
                log.dryRun = t.size() > 16 && t[16] == '1';
                continue;
            }
            if (StartsWith(t, "preflight: ") && (t.find("ok", 11) == 11 || t.find("FAILED", 11) == 11)) {
                log.preflight = t.substr(11);
                continue;
            }
            if (StartsWith(t, "---- ")) {
                std::string file = FileNameA(Trim(t.substr(5)));
                std::string low = LowerA(file);
                if (!log.hosted.count(low)) log.order.push_back(low);
                cur = &log.hosted[low];
                *cur = BridgeHosted{};
                cur->file = file;
                continue;
            }
            if (StartsWith(t, "[patch] summary ")) {
                // [patch] summary <dll> (<when>): N ok, N warned, N blocked, N left writable  (cumulative; last one wins)
                std::string rest = t.substr(16);
                size_t sp = rest.find(" (");
                if (sp == std::string::npos) continue;
                auto it = log.hosted.find(LowerA(rest.substr(0, sp)));
                if (it == log.hosted.end()) continue;
                unsigned ok = 0, warned = 0, blocked = 0;
                size_t colon = rest.find("): ");
                if (colon != std::string::npos &&
                    sscanf(rest.c_str() + colon + 3, "%u ok, %u warned, %u blocked", &ok, &warned, &blocked) == 3) {
                    it->second.patchOk = (int)ok;
                    it->second.patchWarned = (int)warned;
                    it->second.patchBlocked = (int)blocked;
                    it->second.patchSummary = true;
                }
                continue;
            }
            if (StartsWith(t, "[fault] first-chance exception")) {
                std::string low = LowerA(t);
                for (auto& [name, h] : log.hosted)
                    if (low.find(name) != std::string::npos) h.faults++;
                continue;
            }
            if (line.empty() || line[0] != ' ') {
                if (t == "done") cur = nullptr;  // end of the load phase
                continue;
            }
            if (!cur) continue;
            // lines inside a "---- <dll>" block are indented by two spaces
            if (StartsWith(t, "target: ")) {
                cur->target = t.substr(8);
                cur->translated = t.find("-> TRANSLATED") != std::string::npos;
            } else if (StartsWith(t, "T1 SKSEPlugin_Load returned ")) {
                cur->outcome = t.find("returned true") != std::string::npos ? "loaded" : "SKSEPlugin_Load returned false";
            } else if (StartsWith(t, "T1 SKSEPlugin_Load raised SEH exception ")) {
                cur->outcome = "crashed in SKSEPlugin_Load (exception " + Trim(t.substr(40)) + ")";
            } else if (StartsWith(t, "SKIP: ")) {
                cur->outcome = "skipped: " + t.substr(6);
                cur->errors.push_back(t);
            } else if (StartsWith(t, "dry_run: not loaded")) {
                cur->outcome = "dry run: not loaded";
            } else if (StartsWith(t, "ERROR: ")) {
                cur->errors.push_back(t);
            } else if (StartsWith(t, "RTTI: INCOMPATIBLE VTABLE")) {
                cur->rttiIncompatible++;
            }
        }
        for (auto& [name, h] : log.hosted) h.status = BridgeHostedStatus(&h);
        return log;
    }

    std::string BridgeHostedStatus(const BridgeHosted* h)
    {
        if (!h) return "warn";
        if (h->outcome == "loaded") {
            if (h->patchBlocked || h->rttiIncompatible || h->faults) return "warn";
            return "ok";
        }
        if (h->outcome.empty() || h->outcome == "dry run: not loaded") return "warn";
        return "bad";
    }

    std::string BridgeHosted::Summary() const
    {
        std::string s;
        if (outcome == "loaded") s = translated ? "loaded, Address Library IDs translated" : "loaded (no ID translation needed)";
        else if (outcome.empty()) s = "no load result in the log (the game may have stopped while loading it)";
        else s = outcome;
        if (!target.empty()) s += " [" + target + "]";
        if (patchSummary && (patchOk || patchWarned || patchBlocked))
            s += "; game-code patches: " + std::to_string(patchOk) + " ok, " + std::to_string(patchWarned) + " warned, " +
                 std::to_string(patchBlocked) + " refused";
        if (patchBlocked)
            s += " (SKSE-Bridge refused " + std::to_string(patchBlocked) + " patch(es) that would land on changed 1.7 code, so the "
                 "features behind them don't work)";
        if (rttiIncompatible)
            s += "; " + std::to_string(rttiIncompatible) + " class(es) derive from a game class whose vtable changed in 1.7.99 "
                 "(RTTI: INCOMPATIBLE VTABLE)";
        if (faults) s += "; " + std::to_string(faults) + " exception(s) through it logged as [fault]";
        for (auto& e : errors)
            if (e.rfind("SKIP: ", 0) != 0) s += "; " + e;
        return s;
    }

    std::string BridgeHostedText(const BridgeHosted* h, const std::string& skseStatus, const std::string& skseText, bool lastRun)
    {
        std::string s = "Hosted by SKSE-Bridge (from the Legacy folder): ";
        if (skseStatus == "bad" && !skseText.empty()) {
            std::string why = skseText;
            if (why.rfind("SKSE won't load it ", 0) == 0) why = why.substr(19);
            s += "SKSE itself refuses it " + why + " SKSE-Bridge loads it instead and translates its Address Library IDs. ";
        } else {
            s += "SKSE-Bridge loads it, not SKSE. ";
        }
        if (h) s += std::string(lastRun ? "SKSE-Bridge.log, last run: " : "SKSE-Bridge.log: ") + h->Summary() + ".";
        else s += lastRun ? "Not in SKSE-Bridge.log from the last run." : "Not found in SKSE-Bridge.log.";
        return s;
    }
}
