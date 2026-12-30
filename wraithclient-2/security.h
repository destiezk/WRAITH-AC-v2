#pragma once
#include <windows.h>
#include <string>

bool IsTestModeEnabled();
bool IsDebugModeEnabled();
bool IsRunningAsAdmin();
void PerformSecurityChecks();        
