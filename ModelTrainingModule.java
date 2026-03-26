package com.phishing.training;

import com.phishing.dataset.DatasetModule;
import com.phishing.dataset.DatasetModule.DataEntry;
import com.phishing.feature.FeatureExtractionModule;
import com.phishing.ml.MachineLearningModule;
import com.phishing.url.URLProcessingModule;

import java.util.List;

/**
 * MODULE 6: Model Training Module
 * Orchestrates the end-to-end training pipeline:
 *   1. Load dataset from DatasetModule
 *   2. Process each URL with URLProcessingModule
 *   3. Extract features with FeatureExtractionModule
 *   4. Train the MachineLearningModule model
 *   5. Evaluate accuracy on training data
 */
public class ModelTrainingModule {

    private final MachineLearningModule   mlModule;
    private final DatasetModule           datasetModule;
    private final FeatureExtractionModule featureExtractor;
    private final URLProcessingModule     urlProcessor;

    public ModelTrainingModule(MachineLearningModule mlModule, DatasetModule datasetModule) {
        this.mlModule         = mlModule;
        this.datasetModule    = datasetModule;
        this.featureExtractor = new FeatureExtractionModule();
        this.urlProcessor     = new URLProcessingModule();
    }

    /**
     * Runs the complete training pipeline.
     */
    public void trainModel() {
        System.out.println("\n[TRAINING MODULE] ===== STARTING TRAINING PIPELINE =====");

        // Step 1: Load dataset
        List<DataEntry> entries = datasetModule.getShuffledDataset();
        int n = entries.size();
        System.out.println("[TRAINING MODULE] Dataset loaded: " + n + " samples.");

        // Step 2: Build feature matrix and label array
        double[][] featureMatrix = new double[n][];
        int[]      labels        = new int[n];

        int skipped = 0;
        for (int i = 0; i < n; i++) {
            DataEntry entry = entries.get(i);
            try {
                String processed = urlProcessor.addSchemeIfMissing(entry.url.trim().toLowerCase());
                featureMatrix[i] = featureExtractor.extract(processed);
                labels[i]        = entry.label;
            } catch (Exception e) {
                // Use zero-vector for invalid entries
                featureMatrix[i] = new double[featureExtractor.getFeatureCount()];
                labels[i]        = entry.label;
                skipped++;
            }
        }

        if (skipped > 0) {
            System.out.println("[TRAINING MODULE] Skipped/zero-padded entries: " + skipped);
        }

        // Step 3: Train the ML model
        System.out.println("[TRAINING MODULE] Training Gaussian Naive Bayes model...");
        mlModule.train(featureMatrix, labels);

        // Step 4: Evaluate training accuracy
        evaluateAccuracy(featureMatrix, labels);

        // Step 5: Print model parameters
        mlModule.printModelParameters();

        System.out.println("[TRAINING MODULE] ===== TRAINING PIPELINE COMPLETE =====\n");
    }

    /**
     * Evaluates accuracy on the training set.
     */
    private void evaluateAccuracy(double[][] featureMatrix, int[] labels) {
        int correct = 0;
        int tp = 0, tn = 0, fp = 0, fn = 0;

        for (int i = 0; i < labels.length; i++) {
            int predicted = mlModule.predict(featureMatrix[i]);
            int actual    = labels[i];

            if (predicted == actual) correct++;
            if (predicted == 1 && actual == 1) tp++;
            if (predicted == 0 && actual == 0) tn++;
            if (predicted == 1 && actual == 0) fp++;
            if (predicted == 0 && actual == 1) fn++;
        }

        double accuracy  = (double) correct / labels.length * 100.0;
        double precision = (tp + fp > 0) ? (double) tp / (tp + fp) * 100.0 : 0;
        double recall    = (tp + fn > 0) ? (double) tp / (tp + fn) * 100.0 : 0;
        double f1        = (precision + recall > 0)
                           ? 2 * precision * recall / (precision + recall) : 0;

        System.out.println("\n[TRAINING MODULE] ===== TRAINING EVALUATION =====");
        System.out.printf("  Accuracy  : %.2f%%%n", accuracy);
        System.out.printf("  Precision : %.2f%%%n", precision);
        System.out.printf("  Recall    : %.2f%%%n", recall);
        System.out.printf("  F1 Score  : %.2f%%%n", f1);
        System.out.println("\n  Confusion Matrix:");
        System.out.println("               Predicted");
        System.out.println("               SAFE   PHISHING");
        System.out.printf("  Actual SAFE     %3d      %3d%n", tn, fp);
        System.out.printf("  Actual PHISH    %3d      %3d%n", fn, tp);
        System.out.println("[TRAINING MODULE] =================================");
    }

    /**
     * Checks if the model has been trained.
     */
    public boolean isModelReady() {
        return mlModule.isTrained();
    }
}
