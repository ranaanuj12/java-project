package com.phishing.prediction;

import com.phishing.feature.FeatureExtractionModule;
import com.phishing.ml.MachineLearningModule;
import com.phishing.url.URLProcessingModule;

/**
 * MODULE 7: Prediction Module
 * Takes a URL and produces a phishing prediction.
 * Combines URL processing, feature extraction, and ML model inference.
 *
 * Output: "PHISHING" or "SAFE" with confidence score.
 */
public class PredictionModule {

    private static final double PHISHING_THRESHOLD = 0.5; // above this = PHISHING

    private final MachineLearningModule   mlModule;
    private final FeatureExtractionModule featureExtractor;
    private final URLProcessingModule     urlProcessor;

    // Rule-based pre-checks (fast path before ML model)
    private static final String[] KNOWN_SAFE_DOMAINS = {
        "google.com", "wikipedia.org", "github.com", "stackoverflow.com",
        "microsoft.com", "apple.com", "amazon.com", "youtube.com"
    };

    public PredictionModule(MachineLearningModule mlModule,
                            FeatureExtractionModule featureExtractor,
                            URLProcessingModule urlProcessor) {
        this.mlModule         = mlModule;
        this.featureExtractor = featureExtractor;
        this.urlProcessor     = urlProcessor;

        // Auto-train on first use with default data if not trained
        if (!mlModule.isTrained()) {
            autoTrain();
        }
    }

    /**
     * Predicts whether the given URL is PHISHING or SAFE.
     *
     * @param processedURL a pre-processed URL string
     * @return "PHISHING" or "SAFE"
     */
    public String predict(String processedURL) {
        System.out.println("\n[PREDICTION MODULE] Analyzing: " + processedURL);

        // Rule 1: Known-safe domain fast path
        if (isKnownSafeDomain(processedURL)) {
            System.out.println("[PREDICTION MODULE] Known safe domain detected. Skipping ML.");
            return "SAFE";
        }

        // Rule 2: IP-based URL is suspicious
        if (urlProcessor.countSubdomains(processedURL) > 3) {
            System.out.println("[PREDICTION MODULE] Too many subdomains detected (rule-based).");
            return "PHISHING";
        }

        // Step: Extract features
        double[] features = featureExtractor.extract(processedURL);

        // Step: ML-based prediction
        if (!mlModule.isTrained()) {
            System.out.println("[PREDICTION MODULE] Model not trained, using heuristic only.");
            return heuristicPredict(features);
        }

        int    predictedClass = mlModule.predict(features);
        double confidence     = mlModule.getPhishingConfidence(features);

        String result = (predictedClass == 1) ? "PHISHING" : "SAFE";
        String level  = confidenceLevel(confidence);

        System.out.printf("[PREDICTION MODULE] Result     : %s%n", result);
        System.out.printf("[PREDICTION MODULE] Confidence : %.1f%% (%s)%n", confidence * 100, level);

        return result;
    }

    /**
     * Returns a full prediction report as a formatted string.
     */
    public PredictionResult predictWithDetails(String rawURL) {
        String processed  = urlProcessor.process(rawURL);
        double[] features = featureExtractor.extract(processed);

        int    clazz      = mlModule.isTrained() ? mlModule.predict(features) : heuristicClass(features);
        double confidence = mlModule.isTrained() ? mlModule.getPhishingConfidence(features) : 0.5;
        String label      = (clazz == 1) ? "PHISHING" : "SAFE";

        return new PredictionResult(rawURL, processed, label, confidence, features);
    }

    // ---- Helper Methods ----

    private boolean isKnownSafeDomain(String url) {
        String domain = urlProcessor.extractDomain(url);
        for (String safe : KNOWN_SAFE_DOMAINS) {
            if (domain.endsWith(safe)) return true;
        }
        return false;
    }

    private String heuristicPredict(double[] features) {
        return (heuristicClass(features) == 1) ? "PHISHING" : "SAFE";
    }

    private int heuristicClass(double[] features) {
        int score = 0;
        if (features[0] > 75)  score++; // long URL
        if (features[3] == 1)  score++; // IP address
        if (features[4] == 0)  score++; // no HTTPS
        if (features[5] > 3)   score++; // many special chars
        if (features[7] == 1)  score++; // suspicious keyword
        return (score >= 3) ? 1 : 0;
    }

    private String confidenceLevel(double confidence) {
        if (confidence >= 0.85) return "HIGH";
        if (confidence >= 0.60) return "MEDIUM";
        return "LOW";
    }

    /**
     * Auto-trains the model with default dataset when first accessed.
     */
    private void autoTrain() {
        System.out.println("[PREDICTION MODULE] Model not found. Auto-training with built-in dataset...");
        com.phishing.dataset.DatasetModule   ds = new com.phishing.dataset.DatasetModule();
        com.phishing.training.ModelTrainingModule trainer =
            new com.phishing.training.ModelTrainingModule(mlModule, ds);
        trainer.trainModel();
    }

    // ---- Inner Result Class ----

    /** Holds the full prediction result. */
    public static class PredictionResult {
        public final String   rawURL;
        public final String   processedURL;
        public final String   label;
        public final double   confidence;
        public final double[] features;

        public PredictionResult(String rawURL, String processedURL,
                                String label, double confidence, double[] features) {
            this.rawURL       = rawURL;
            this.processedURL = processedURL;
            this.label        = label;
            this.confidence   = confidence;
            this.features     = features;
        }

        @Override
        public String toString() {
            return String.format("URL: %s | Result: %s | Confidence: %.1f%%",
                rawURL, label, confidence * 100);
        }
    }
}
