#pragma once
#include "main.h"
#include <string>
#include <vector>
#include <cmath>

struct DllFingerprint {
    std::string name;              
    float fileSize;                 
    float numSections;              
    float numImports;               
    float numExports;               
    float entryPointRVA;             
    float imageBase;               
    float hasDebugInfo;                  
    float hasTLS;                         
    float suspiciousAPICount;        
    float entropy;                 
    float tolerance;                   
};

static const std::vector<DllFingerprint> TRUSTED_DLL_FINGERPRINTS = {
    {
        "sensfix.asi",
        158720.0f,       
        5.0f,            
        2.0f,            
        0.0f,            
        39761.0f,        
        2.68435e+08f,    
        1.0f,            
        0.0f,            
        3.0f,            
        6.11311f,        
        0.01f             
    },

    {
        "vorbisfile.dll",
        53760.0f,
        4.0f,
        1.0f,
        8.0f,
        6667.0f,
        2.68435e+08f,
        0.0f,
        0.0f,
        4.0f,
        6.20513f,
        0.01f
    },

    {
        "Y-Axis_Sensitivity_Fix_gta3vcsa.asi",
        71680.0f,
        5.0f,
        1.0f,
        0.0f,
        6360.0f,
        2.68435e+08f,
        1.0f,
        0.0f,
        2.0f,
        6.18435f,
        0.01f
    },

    {
        "RefreshRateFixByDarkP1xel32.asi",
        75264.0f,
        3.0f,
        1.0f,
        0.0f,
        201376.0f,
        2.68435e+08f,
        0.0f,
        0.0f,
        3.0f,
        7.73947,
        0.01f
    },

    {
        "RefreshRateFixByDarkP1xel32.ASI",
        75264.0f,
        3.0f,
        1.0f,
        0.0f,
        201376.0f,
        2.68435e+08f,
        0.0f,
        0.0f,
        3.0f,
        7.73947,
        0.01f
    },

    {
       "FramerateVigilante.SA.asi",
        255488.0f,
        5.0f,
        1.0f,
        0.0f,
        54844.0f,
        2.68435e+08f,
        1.0f,
        0.0f,
        2.0f,
        6.1502,
        0.01f
    },

    {
        "sensfix XY.asi",
        71680.0f,
        5.0f,
        1.0f,
        0.0f,
        6360.0f,
        2.68435e+08f,
        1.0f,
        0.0f,
        2.0f,
        6.1843,
        0.01f
    },

    {
        "PreciseFramerateLimiter.asi",
        212992.0f,
        5.0f,
        2.0f,
        0.0f,
        48963.0f,
        2.68435e+08f,
        1.0f,
        1.0f,
        2.0f,
        6.00516,
        0.01f
    },

    {
        "modloader.asi",
        700928.0f,
        6.0f,
        4.0f,
        2.0f,
        345655.0f,
        2.68435e+08f,
        1.0f,
        0.0f,
        2.0f,
        6.0293,
        0.01f
    },

    {
        "DiscordHook.dll",
            1109944.0f,
            6.0f,
            8.0f,
            1.0f,
            746592.0f,
            2.68435e+08f,
            1.0f,
            1.0f,
            4.0f,
            6.0432,
            0.01f
    },

    {
        "WRAITH-AC.asi",
        396288.0f,
        6.0f,
        5.0f,
        0.0f,
        149873.0f,
        2.68435e+08f,
        1.0f,
        1.0f,
        4.0f,
        6.4378,
        0.01f
    },

    {
        "SilentPatchSA.asi",
        282624.0f,
        5.0f,
        2.0f,
        4.0f,
        137312.0f,
        2.68435e+08f,
        1.0f,
        0.0f,
        3.0f,
        6.10715,
        0.01f
    }
};

inline bool MatchesFingerprint(const DllFeatures& features, const DllFingerprint& fp) {
    auto withinTolerance = [](float value, float expected, float tolerance) {
        return std::abs(value - expected) <= (expected * tolerance);
        };

    return withinTolerance(features.fileSize, fp.fileSize, fp.tolerance) &&
        withinTolerance(features.numSections, fp.numSections, fp.tolerance) &&
        withinTolerance(features.numImports, fp.numImports, fp.tolerance) &&
        withinTolerance(features.numExports, fp.numExports, fp.tolerance) &&
        withinTolerance(features.entryPointRVA, fp.entryPointRVA, fp.tolerance) &&
        withinTolerance(features.imageBase, fp.imageBase, fp.tolerance) &&
        features.hasDebugInfo == fp.hasDebugInfo &&
        features.hasTLS == fp.hasTLS &&
        withinTolerance(features.suspiciousAPICount, fp.suspiciousAPICount, fp.tolerance) &&
        withinTolerance(features.entropy, fp.entropy, fp.tolerance);
}

inline bool IsTrustedByFingerprint(const std::string& filename, const DllFeatures& features) {
    std::string lowerName = filename;
    std::transform(lowerName.begin(), lowerName.end(), lowerName.begin(), ::tolower);

    for (const auto& fp : TRUSTED_DLL_FINGERPRINTS) {
        std::string fpNameLower = fp.name;
        std::transform(fpNameLower.begin(), fpNameLower.end(), fpNameLower.begin(), ::tolower);

        if (lowerName.find(fpNameLower) != std::string::npos) {
            if (MatchesFingerprint(features, fp)) {
                return true;     
            }
        }
    }

    return false;      
}