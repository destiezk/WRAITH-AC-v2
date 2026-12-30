#include "main.h"
#include "ai_dll_detector.h"
#include "dll_feature_extractor.h"
#include "dll_fingerprints.h"
#include "resource.h"
#include "xorstr.hpp"
#include <iostream>
#include <windows.h>
#include <filesystem>

extern HINSTANCE g_hInstance;

static const float DETECTION_THRESHOLD = 0.9995f;

void FatalError(const std::string& msg) {
    MessageBoxA(NULL, msg.c_str(), xorstr_("WraithAC - Fatal Error"),
        MB_OK | MB_ICONERROR | MB_SYSTEMMODAL | MB_TOPMOST | MB_SETFOREGROUND);

    TerminateProcess(GetCurrentProcess(), 1);
}

AIDllDetector::AIDllDetector()
    : m_lastConfidence(0.0f), m_initialized(false) {
}

AIDllDetector::~AIDllDetector() {
    try {
        m_session.reset();
        m_env.reset();
    }
    catch (...) {
    }
}

bool AIDllDetector::InitializeFromResource() {
    try {
        std::cout << xorstr_("[AI] Attempting to load model from embedded resource...") << std::endl;

        HMODULE hModule = GetModuleHandle(NULL);
        if (!hModule) {
            FatalError(xorstr_("[AI] FATAL: GetModuleHandle failed!"));
        }

        std::cout << xorstr_("[AI] Module handle: ") << hModule << std::endl;

        HRSRC hRes = FindResource(hModule, MAKEINTRESOURCE(IDR_AI_MODEL), RT_RCDATA);
        if (!hRes) {
            FatalError(xorstr_("[AI] FATAL: AI Model resource not found! Corrupted build?"));
        }

        std::cout << xorstr_("[AI] Resource found!") << std::endl;

        HGLOBAL hData = LoadResource(hModule, hRes);
        if (!hData) {
            FatalError(xorstr_("[AI] FATAL: Failed to load AI Model resource!"));
        }

        void* pModelData = LockResource(hData);
        DWORD modelSize = SizeofResource(hModule, hRes);

        std::cout << xorstr_("[AI] Model size: ") << modelSize << xorstr_(" bytes") << std::endl;

        if (!pModelData || modelSize == 0) {
            FatalError(xorstr_("[AI] FATAL: AI Model data is empty or invalid!"));
        }

        std::cout << xorstr_("[AI] Initializing ONNX Runtime environment...") << std::endl;

        m_env = std::make_unique<Ort::Env>(ORT_LOGGING_LEVEL_WARNING, "DllDetector");
        std::cout << xorstr_("[AI] Environment created") << std::endl;

        Ort::SessionOptions sessionOptions;
        sessionOptions.SetIntraOpNumThreads(1);
        sessionOptions.SetGraphOptimizationLevel(GraphOptimizationLevel::ORT_ENABLE_BASIC);

        std::cout << xorstr_("[AI] Creating session from memory...") << std::endl;

        m_session = std::make_unique<Ort::Session>(*m_env, pModelData, modelSize, sessionOptions);

        std::cout << xorstr_("[AI] Session created successfully!") << std::endl;

        m_initialized = true;
        std::cout << xorstr_("[AI] ✓ Model loaded successfully from embedded resource!") << std::endl;
        return true;
    }
    catch (const Ort::Exception& e) {
        std::string err = xorstr_("[AI] FATAL ONNX Error: ") + std::string(e.what());
        FatalError(err);
        return false;
    }
    catch (const std::exception& e) {
        std::string err = xorstr_("[AI] FATAL Exception: ") + std::string(e.what());
        FatalError(err);
        return false;
    }
    catch (...) {
        FatalError(xorstr_("[AI] FATAL: Unknown error during AI initialization."));
        return false;
    }
}

bool AIDllDetector::IsSuspicious(const std::string& dllPath) {
    if (!m_initialized) {
        FatalError(xorstr_("[AI] FATAL: Attempted scan with uninitialized AI model!"));
        return false;
    }

    try {
        DllFeatures features = DllFeatureExtractor::ExtractFeatures(dllPath);

        std::filesystem::path p(dllPath);
        std::string filename = p.filename().string();

        if (IsTrustedByFingerprint(filename, features)) {
            std::cout << xorstr_("[FINGERPRINT] ") << filename << xorstr_(" matches trusted signature - ALLOWED") << std::endl;
            m_lastConfidence = 0.0f;
            return false;
        }

        std::vector<float> inputData = {
            features.fileSize / 10000000.0f,
            features.numSections / 10.0f,
            features.numImports / 100.0f,
            features.numExports / 100.0f,
            features.entryPointRVA / 1000000.0f,
            features.imageBase / 4294967295.0f,
            static_cast<float>(features.hasDebugInfo),
            static_cast<float>(features.hasTLS),
            features.suspiciousAPICount / 10.0f,
            features.entropy / 8.0f
        };

        std::vector<int64_t> inputShape = { 1, 10 };
        auto memoryInfo = Ort::MemoryInfo::CreateCpu(OrtArenaAllocator, OrtMemTypeDefault);
        Ort::Value inputTensor = Ort::Value::CreateTensor<float>(
            memoryInfo, inputData.data(), inputData.size(),
            inputShape.data(), inputShape.size());

        const char* inputNames[] = { "float_input" };
        const char* outputNames[] = { "label", "probabilities" };

        auto outputTensors = m_session->Run(
            Ort::RunOptions{ nullptr },
            inputNames, &inputTensor, 1,
            outputNames, 2);

        int64_t* prediction = outputTensors[0].GetTensorMutableData<int64_t>();
        float* probabilities = outputTensors[1].GetTensorMutableData<float>();

        m_lastConfidence = probabilities[1];

        bool isSuspicious = (m_lastConfidence >= DETECTION_THRESHOLD);

        std::cout << xorstr_("[AI] ") << filename << xorstr_(" | ")
            << (isSuspicious ? xorstr_("SUSPICIOUS") : xorstr_("CLEAN"))
            << xorstr_(" | Confidence: ") << (m_lastConfidence * 100.0f) << "%"
            << std::endl;

        return isSuspicious;
    }
    catch (const Ort::Exception& e) {
        std::cerr << xorstr_("[AI] ONNX inference error: ") << e.what() << std::endl;
        return false;
    }
    catch (const std::exception& e) {
        std::cerr << xorstr_("[AI] Inference exception: ") << e.what() << std::endl;
        return false;
    }
    catch (...) {
        std::cerr << xorstr_("[AI] Unknown error during inference for: ") << dllPath << std::endl;
        return false;
    }
}

float AIDllDetector::GetLastConfidence() const {
    return m_lastConfidence;
}