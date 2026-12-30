#pragma once
#include <string>
#include <memory>
#include <vector>
#include "onnxruntime_cxx_api.h"
#include "dll_feature_extractor.h"

class AIDllDetector {
public:
    AIDllDetector();
    ~AIDllDetector();

    bool InitializeFromResource();

    bool IsSuspicious(const std::string& dllPath);

    float GetLastConfidence() const;

private:
    std::vector<float> NormalizeFeatures(const DllFeatures& features);

    std::unique_ptr<Ort::Env> m_env;             
    std::unique_ptr<Ort::Session> m_session;      
    DllFeatureExtractor m_featureExtractor;      
    bool m_initialized;                            
    float m_lastConfidence;                      
};
