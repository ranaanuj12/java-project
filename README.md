# Phishing Detection System — Java

A full-stack Java application that uses a **Gaussian Naive Bayes** machine learning model to detect phishing URLs in real time.

---

## Project Architecture

```
PhishingDetectionSystem/
│
├── pom.xml                                        ← Maven build file
│
└── src/main/java/com/phishing/
    │
    ├── Main.java                                  ← Entry point
    │
    ├── ui/
    │   └── UserInterface.java                     ← MODULE 1: Console UI & orchestration
    │
    ├── url/
    │   └── URLProcessingModule.java               ← MODULE 2: URL cleaning & normalization
    │
    ├── feature/
    │   └── FeatureExtractionModule.java           ← MODULE 3: 10-dimensional feature vector
    │
    ├── dataset/
    │   └── DatasetModule.java                     ← MODULE 4: Labeled training data (40 URLs)
    │
    ├── ml/
    │   └── MachineLearningModule.java             ← MODULE 5: Gaussian Naive Bayes classifier
    │
    ├── training/
    │   └── ModelTrainingModule.java               ← MODULE 6: Training pipeline + evaluation
    │
    ├── prediction/
    │   └── PredictionModule.java                  ← MODULE 7: Inference + rule-based checks
    │
    └── alert/
        └── AlertModule.java                       ← MODULE 8: Color-coded alerts + session log
```

---

## Modules Overview

| # | Module | File | Responsibility |
|---|--------|------|----------------|
| 1 | User Interface | `UserInterface.java` | Console menu, user interaction, orchestration |
| 2 | URL Processing | `URLProcessingModule.java` | Normalize, validate, parse URLs |
| 3 | Feature Extraction | `FeatureExtractionModule.java` | Extract 10 numerical features from URL |
| 4 | Dataset | `DatasetModule.java` | Manage 40 labeled training samples |
| 5 | Machine Learning | `MachineLearningModule.java` | Gaussian Naive Bayes classifier |
| 6 | Model Training | `ModelTrainingModule.java` | End-to-end training + accuracy evaluation |
| 7 | Prediction | `PredictionModule.java` | Combine rules + ML for final verdict |
| 8 | Alert / Output | `AlertModule.java` | Color-coded terminal alerts + tips |

---

## Features Extracted (Module 3)

| Index | Feature | Description |
|-------|---------|-------------|
| 0 | URL Length | Total character count |
| 1 | Dot Count | Number of dots in domain |
| 2 | Hyphen Count | Number of hyphens in domain |
| 3 | Has IP Address | 1 if domain is an IP, 0 otherwise |
| 4 | Uses HTTPS | 1 if HTTPS, 0 if HTTP |
| 5 | Special Char Count | Count of @, !, =, ?, %, ~ |
| 6 | Subdomain Count | Number of subdomains |
| 7 | Suspicious Keyword | 1 if phishing keywords found |
| 8 | Path Depth | Number of '/' in URL path |
| 9 | Query Param Count | Number of query parameters |

---

## How to Build & Run

### Prerequisites
- Java 17+
- Maven 3.6+

### Build
```bash
cd PhishingDetectionSystem
mvn clean package
```

### Run
```bash
java -jar target/PhishingDetectionSystem.jar
```

### Menu Options
```
1. Check a URL       → Enter any URL and get SAFE/PHISHING verdict
2. Train Model       → Re-train the ML model on the built-in dataset
3. Dataset Info      → View dataset statistics and sample entries
4. Batch URL Scan    → Check multiple URLs at once
5. Exit
```

---

## Example Output

```
Enter URL to check: http://paypal-secure-verify.com/login

[URL MODULE]  Processed URL : http://paypal-secure-verify.com/login
[FEATURE MODULE] Features extracted:
   URL_Length             : 42
   Suspicious_Keyword     : 1
   HTTPS                  : 0
   ...

[PREDICTION MODULE] Result     : PHISHING
[PREDICTION MODULE] Confidence : 93.5% (HIGH)

  ╔══════════════════════════════════════════════╗
  ║  ⚠  PHISHING DETECTED — DO NOT VISIT!  ⚠   ║
  ╠══════════════════════════════════════════════╣
  ║  URL   : http://paypal-secure-verify.com/... ║
  ╚══════════════════════════════════════════════╝

[SAFETY TIPS]
  1. Do NOT enter your personal or financial information.
  ...
```

---

## Technology Stack

- **Language**: Java 17
- **Build Tool**: Maven
- **ML Algorithm**: Gaussian Naive Bayes (custom implementation, no external ML libraries)
- **Interface**: Console/Terminal (no GUI dependencies)

---

## Extending the System

- **Add more training data**: Edit `DatasetModule.java` → `loadSampleData()`
- **Add new features**: Edit `FeatureExtractionModule.java` + update `NUM_FEATURES` in `MachineLearningModule`
- **Swap ML algorithm**: Replace `MachineLearningModule.java` with a different classifier (Decision Tree, KNN, etc.)
- **Add GUI**: Wire `UserInterface.java` to a JavaFX or Swing frontend
- **Add real dataset**: Load from CSV in `DatasetModule.java` using a FileReader
