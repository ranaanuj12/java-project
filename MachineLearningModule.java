package com.phishing.ml;

/**
 * MODULE 5: Machine Learning Module
 * Implements a Naive Bayes Classifier for phishing detection.
 *
 * This is a Gaussian Naive Bayes model that works with continuous features.
 * It learns the mean and variance for each feature per class during training,
 * then uses Bayes' theorem to classify new URLs.
 *
 * Classes: 0 = SAFE, 1 = PHISHING
 */
public class MachineLearningModule {

    private static final int NUM_CLASSES  = 2;  // 0 = SAFE, 1 = PHISHING
    private static final int NUM_FEATURES = 10; // must match FeatureExtractionModule

    // Gaussian parameters per class per feature
    private double[][] mean;     // mean[class][feature]
    private double[][] variance; // variance[class][feature]
    private double[]   classPrior; // P(class)

    private boolean trained = false;

    public MachineLearningModule() {
        mean       = new double[NUM_CLASSES][NUM_FEATURES];
        variance   = new double[NUM_CLASSES][NUM_FEATURES];
        classPrior = new double[NUM_CLASSES];
    }

    /**
     * Trains the Gaussian Naive Bayes model from given feature vectors and labels.
     *
     * @param featureMatrix  rows = samples, cols = features
     * @param labels         class label for each sample (0 or 1)
     */
    public void train(double[][] featureMatrix, int[] labels) {
        if (featureMatrix.length != labels.length) {
            throw new IllegalArgumentException("[ML MODULE] Feature matrix and labels size mismatch.");
        }

        int n = labels.length;
        int[] classCount = new int[NUM_CLASSES];

        // Count samples per class
        for (int label : labels) classCount[label]++;

        // Class prior probabilities
        for (int c = 0; c < NUM_CLASSES; c++) {
            classPrior[c] = (double) classCount[c] / n;
        }

        // Compute mean per class per feature
        double[][] sum = new double[NUM_CLASSES][NUM_FEATURES];
        for (int i = 0; i < n; i++) {
            int c = labels[i];
            for (int f = 0; f < NUM_FEATURES; f++) {
                sum[c][f] += featureMatrix[i][f];
            }
        }
        for (int c = 0; c < NUM_CLASSES; c++) {
            for (int f = 0; f < NUM_FEATURES; f++) {
                mean[c][f] = (classCount[c] > 0) ? sum[c][f] / classCount[c] : 0.0;
            }
        }

        // Compute variance per class per feature (with Laplace smoothing)
        double[][] sumSqDiff = new double[NUM_CLASSES][NUM_FEATURES];
        for (int i = 0; i < n; i++) {
            int c = labels[i];
            for (int f = 0; f < NUM_FEATURES; f++) {
                double diff = featureMatrix[i][f] - mean[c][f];
                sumSqDiff[c][f] += diff * diff;
            }
        }
        for (int c = 0; c < NUM_CLASSES; c++) {
            for (int f = 0; f < NUM_FEATURES; f++) {
                variance[c][f] = (classCount[c] > 1)
                    ? (sumSqDiff[c][f] / classCount[c]) + 1e-9  // smoothing
                    : 1e-9;
            }
        }

        trained = true;
        System.out.println("[ML MODULE] Training complete.");
        System.out.println("[ML MODULE] Safe prior     P(SAFE)    = " + String.format("%.4f", classPrior[0]));
        System.out.println("[ML MODULE] Phishing prior P(PHISHING)= " + String.format("%.4f", classPrior[1]));
    }

    /**
     * Predicts the class (0=SAFE, 1=PHISHING) for a feature vector.
     *
     * @param features feature vector of length NUM_FEATURES
     * @return predicted class index
     */
    public int predict(double[] features) {
        if (!trained) {
            throw new IllegalStateException("[ML MODULE] Model is not trained yet. Call train() first.");
        }

        double[] logProb = computeLogProbabilities(features);
        return (logProb[0] >= logProb[1]) ? 0 : 1;
    }

    /**
     * Returns the confidence (probability) of being phishing (class 1).
     * Value between 0.0 and 1.0.
     */
    public double getPhishingConfidence(double[] features) {
        if (!trained) return 0.5;

        double[] logProb = computeLogProbabilities(features);
        // Convert log-probabilities to normalized probabilities
        double maxLog = Math.max(logProb[0], logProb[1]);
        double prob0  = Math.exp(logProb[0] - maxLog);
        double prob1  = Math.exp(logProb[1] - maxLog);
        double total  = prob0 + prob1;
        return prob1 / total;
    }

    /**
     * Computes log-posterior for each class using Gaussian Naive Bayes.
     */
    private double[] computeLogProbabilities(double[] features) {
        double[] logProb = new double[NUM_CLASSES];
        for (int c = 0; c < NUM_CLASSES; c++) {
            logProb[c] = Math.log(classPrior[c] + 1e-12);
            for (int f = 0; f < NUM_FEATURES; f++) {
                logProb[c] += gaussianLogPDF(features[f], mean[c][f], variance[c][f]);
            }
        }
        return logProb;
    }

    /**
     * Gaussian log probability density function.
     */
    private double gaussianLogPDF(double x, double mu, double sigma2) {
        return -0.5 * Math.log(2 * Math.PI * sigma2)
             - (0.5 * Math.pow(x - mu, 2) / sigma2);
    }

    /** Returns whether the model has been trained. */
    public boolean isTrained() {
        return trained;
    }

    /** Prints model parameters (means per class) for inspection. */
    public void printModelParameters() {
        if (!trained) {
            System.out.println("[ML MODULE] Model not trained yet.");
            return;
        }
        String[] featureNames = {
            "URL_Length", "Dot_Count", "Hyphen_Count", "Has_IP", "HTTPS",
            "Special_Chars", "Subdomains", "Suspicious_KW", "Path_Depth", "Query_Params"
        };
        System.out.println("\n===== MODEL PARAMETERS (Means) =====");
        System.out.printf("%-20s %10s %10s%n", "Feature", "SAFE mean", "PHISH mean");
        System.out.println("-".repeat(44));
        for (int f = 0; f < NUM_FEATURES; f++) {
            System.out.printf("%-20s %10.3f %10.3f%n",
                featureNames[f], mean[0][f], mean[1][f]);
        }
        System.out.println("=".repeat(44));
    }
}

