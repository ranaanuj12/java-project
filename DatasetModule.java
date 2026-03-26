package com.phishing.dataset;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * MODULE 4: Dataset Module
 * Manages the training dataset of labeled URLs.
 * Each entry contains a URL and its label: 1 = PHISHING, 0 = SAFE.
 *
 * In a real system, this would load from a CSV file or database.
 * Here, we use a built-in sample dataset for demonstration.
 */
public class DatasetModule {

    /** A single labeled training sample. */
    public static class DataEntry {
        public final String url;
        public final int label; // 1 = phishing, 0 = safe

        public DataEntry(String url, int label) {
            this.url   = url;
            this.label = label;
        }

        @Override
        public String toString() {
            return String.format("%-60s -> %s", url, (label == 1 ? "PHISHING" : "SAFE"));
        }
    }

    private final List<DataEntry> dataset;

    public DatasetModule() {
        this.dataset = new ArrayList<>();
        loadSampleData();
    }

    /**
     * Loads a built-in sample dataset of phishing and legitimate URLs.
     */
    private void loadSampleData() {
        // ===== SAFE URLs (label = 0) =====
        addEntry("https://www.google.com", 0);
        addEntry("https://www.wikipedia.org/wiki/Java", 0);
        addEntry("https://www.github.com/login", 0);
        addEntry("https://www.amazon.com/products", 0);
        addEntry("https://www.youtube.com/watch?v=abc", 0);
        addEntry("https://stackoverflow.com/questions", 0);
        addEntry("https://www.microsoft.com/en-us/windows", 0);
        addEntry("https://www.apple.com/iphone", 0);
        addEntry("https://www.bbc.co.uk/news", 0);
        addEntry("https://www.reddit.com/r/programming", 0);
        addEntry("https://www.linkedin.com/in/user", 0);
        addEntry("https://www.nytimes.com/section/technology", 0);
        addEntry("https://www.paypal.com/us/home", 0);
        addEntry("https://www.ebay.com/deals", 0);
        addEntry("https://www.twitter.com/home", 0);
        addEntry("https://www.cloudflare.com/products", 0);
        addEntry("https://www.oracle.com/java", 0);
        addEntry("https://docs.spring.io/spring-framework", 0);
        addEntry("https://www.w3schools.com/java", 0);
        addEntry("https://maven.apache.org/guides", 0);

        // ===== PHISHING URLs (label = 1) =====
        addEntry("http://paypal-secure-account-verify.com/login", 1);
        addEntry("http://192.168.1.1/update-account", 1);
        addEntry("http://www.amazon-deals-winner.tk/free", 1);
        addEntry("http://secure-ebay.login-verify.com/signin", 1);
        addEntry("http://faceb00k-login.com/account", 1);
        addEntry("http://update-banking-info.xyz/confirm", 1);
        addEntry("http://apple-id-suspend.com/verify", 1);
        addEntry("http://google-lucky-winner.ml/prize", 1);
        addEntry("http://netflx-signin.info/password", 1);
        addEntry("http://microsoft-update-alert.tk/secure", 1);
        addEntry("http://172.16.254.1/phishing/login.php", 1);
        addEntry("http://bank-account-alert-secure.com/update", 1);
        addEntry("http://dhl-parcel-verify.net/click-here", 1);
        addEntry("http://instagram-verify-acct.com/confirm", 1);
        addEntry("http://whatsapp-prize-winner.info/free", 1);
        addEntry("http://twitter-safety-alert.ml/signin", 1);
        addEntry("http://chase-bank-secure-verify.com/login", 1);
        addEntry("http://amaz0n-order-confirm.com/account", 1);
        addEntry("http://dropbox-secure-login.net/signin", 1);
        addEntry("http://steam-giveaway-free.xyz/winner", 1);
    }

    /** Adds a new data entry to the dataset. */
    public void addEntry(String url, int label) {
        dataset.add(new DataEntry(url, label));
    }

    /** Returns the full dataset. */
    public List<DataEntry> getDataset() {
        return Collections.unmodifiableList(dataset);
    }

    /** Returns total number of samples. */
    public int getTotalSize() {
        return dataset.size();
    }

    /** Returns number of phishing samples. */
    public long getPhishingCount() {
        return dataset.stream().filter(e -> e.label == 1).count();
    }

    /** Returns number of safe samples. */
    public long getSafeCount() {
        return dataset.stream().filter(e -> e.label == 0).count();
    }

    /** Prints a summary of the dataset. */
    public void printDatasetInfo() {
        System.out.println("\n========== DATASET INFORMATION ==========");
        System.out.println("  Total Samples   : " + getTotalSize());
        System.out.println("  Safe URLs       : " + getSafeCount());
        System.out.println("  Phishing URLs   : " + getPhishingCount());
        System.out.println("-----------------------------------------");
        System.out.println("  Sample Entries:");
        int displayed = 0;
        for (DataEntry entry : dataset) {
            if (displayed >= 6) { System.out.println("  ... and more."); break; }
            System.out.println("  " + entry);
            displayed++;
        }
        System.out.println("=========================================");
    }

    /** Returns a shuffled copy of the dataset for training. */
    public List<DataEntry> getShuffledDataset() {
        List<DataEntry> shuffled = new ArrayList<>(dataset);
        Collections.shuffle(shuffled);
        return shuffled;
    }
}
