package com.phishing.ui;

import com.phishing.alert.AlertModule;
import com.phishing.dataset.DatasetModule;
import com.phishing.feature.FeatureExtractionModule;
import com.phishing.ml.MachineLearningModule;
import com.phishing.prediction.PredictionModule;
import com.phishing.training.ModelTrainingModule;
import com.phishing.url.URLProcessingModule;

import java.util.Scanner;

/**
 * MODULE 1: User Interface Module
 * Handles all user interactions via a console-based menu.
 * Coordinates calls to other modules based on user input.
 */
public class UserInterface {

    private final URLProcessingModule urlProcessor;
    private final FeatureExtractionModule featureExtractor;
    private final DatasetModule datasetModule;
    private final MachineLearningModule mlModule;
    private final ModelTrainingModule trainingModule;
    private final PredictionModule predictionModule;
    private final AlertModule alertModule;
    private final Scanner scanner;

    public UserInterface() {
        this.urlProcessor     = new URLProcessingModule();
        this.featureExtractor = new FeatureExtractionModule();
        this.datasetModule    = new DatasetModule();
        this.mlModule         = new MachineLearningModule();
        this.trainingModule   = new ModelTrainingModule(mlModule, datasetModule);
        this.predictionModule = new PredictionModule(mlModule, featureExtractor, urlProcessor);
        this.alertModule      = new AlertModule();
        this.scanner          = new Scanner(System.in);
    }

    /** Launch the main UI loop. */
    public void launch() {
        printBanner();
        boolean running = true;

        while (running) {
            printMenu();
            String choice = scanner.nextLine().trim();

            switch (choice) {
                case "1" -> handleURLCheck();
                case "2" -> handleModelTraining();
                case "3" -> handleDatasetInfo();
                case "4" -> handleBatchScan();
                case "5" -> {
                    System.out.println("\n[INFO] Exiting Phishing Detection System. Stay safe online!");
                    running = false;
                }
                default  -> System.out.println("[WARN] Invalid option. Please enter 1-5.");
            }
        }
        scanner.close();
    }

    /** Handle single URL phishing check. */
    private void handleURLCheck() {
        System.out.println("\n--- CHECK A URL ---");
        System.out.print("Enter URL to check: ");
        String rawInput = scanner.nextLine().trim();

        if (rawInput.isEmpty()) {
            System.out.println("[ERROR] No URL entered.");
            return;
        }

        // Process URL
        String processedURL = urlProcessor.process(rawInput);
        System.out.println("[URL MODULE]  Processed URL : " + processedURL);

        // Extract features
        double[] features = featureExtractor.extract(processedURL);
        System.out.println("[FEATURE MODULE] Features extracted: " + featureExtractor.featureSummary(features));

        // Predict
        String result = predictionModule.predict(processedURL);
        System.out.println("[PREDICTION] Result: " + result);

        // Alert
        alertModule.issueAlert(processedURL, result);
    }

    /** Train the ML model with loaded dataset. */
    private void handleModelTraining() {
        System.out.println("\n--- TRAIN MODEL ---");
        System.out.println("[INFO] Loading dataset and training model...");
        trainingModule.trainModel();
        System.out.println("[INFO] Model training complete.");
    }

    /** Show dataset statistics. */
    private void handleDatasetInfo() {
        System.out.println("\n--- DATASET INFO ---");
        datasetModule.printDatasetInfo();
    }

    /** Batch scan multiple URLs. */
    private void handleBatchScan() {
        System.out.println("\n--- BATCH URL SCAN ---");
        System.out.println("Enter URLs (one per line). Type 'done' when finished:");

        int phishing = 0, safe = 0;
        while (true) {
            System.out.print("> ");
            String line = scanner.nextLine().trim();
            if (line.equalsIgnoreCase("done")) break;
            if (line.isEmpty()) continue;

            String result = predictionModule.predict(urlProcessor.process(line));
            alertModule.issueAlert(line, result);

            if (result.equalsIgnoreCase("PHISHING")) phishing++;
            else safe++;
        }

        System.out.println("\n========== BATCH SCAN SUMMARY ==========");
        System.out.println("  Total Safe URLs    : " + safe);
        System.out.println("  Total Phishing URLs: " + phishing);
        System.out.println("=========================================");
    }

    private void printMenu() {
        System.out.println("\n╔══════════════════════════════╗");
        System.out.println("║         MAIN MENU            ║");
        System.out.println("╠══════════════════════════════╣");
        System.out.println("║  1. Check a URL              ║");
        System.out.println("║  2. Train Model              ║");
        System.out.println("║  3. Dataset Info             ║");
        System.out.println("║  4. Batch URL Scan           ║");
        System.out.println("║  5. Exit                     ║");
        System.out.println("╚══════════════════════════════╝");
        System.out.print("Select option: ");
    }

    private void printBanner() {
        System.out.println();
        System.out.println("  ██████╗ ██╗  ██╗██╗███████╗██╗  ██╗██╗███╗   ██╗ ██████╗ ");
        System.out.println("  ██╔══██╗██║  ██║██║██╔════╝██║  ██║██║████╗  ██║██╔════╝ ");
        System.out.println("  ██████╔╝███████║██║███████╗███████║██║██╔██╗ ██║██║  ███╗");
        System.out.println("  ██╔═══╝ ██╔══██║██║╚════██║██╔══██║██║██║╚██╗██║██║   ██║");
        System.out.println("  ██║     ██║  ██║██║███████║██║  ██║██║██║ ╚████║╚██████╔╝");
        System.out.println("  ╚═╝     ╚═╝  ╚═╝╚═╝╚══════╝╚═╝  ╚═╝╚═╝╚═╝  ╚═══╝ ╚═════╝ ");
        System.out.println("             D E T E C T I O N   S Y S T E M");
        System.out.println();
    }
}
