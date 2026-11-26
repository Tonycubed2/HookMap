#pragma once
#include "Analyzer.h"
#include "Report.h"

namespace hm
{
    // Pre-launch check: finds the game and the active MO2 profile, works out which copy of every
    // Data\SKSE\Plugins DLL the game would see, and applies SKSE's own load rules to each one.
    // Returns false (with r.problems filled) when the game can't be found.
    // shareRepl receives the replacement pairs --share uses.
    bool RunDllCheck(const Options& opt, DllCheckReport& r, std::vector<std::pair<std::wstring, std::wstring>>& shareRepl);

    // Short console summary.
    void PrintDllCheck(const DllCheckReport& r);
}
