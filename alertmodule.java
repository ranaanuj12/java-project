package com.phishing.alert;

import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.List;

/**
 * MODULE 8: Output / Alert Module
 * Responsible for generating alerts and outputting results to the user
 * after a phishing prediction has been made.
 *
 * Features:
 *  - Color-coded console alerts (SAFE / WARNING / DANGER)
 *  - Timestamped alert log
 *  - Actionable safety tips
 *  - Alert history for the current session
 */
public class AlertModule {

    private static final String ANSI_RED    = "\u001B[31m";
    private static final String ANSI_GREEN  = "\u001B[32m";
    private static final String ANSI_YELLOW = "\u001B[33m";
    private static final String ANSI_BOLD   = "\u001B[1m";
    private static final String ANSI_RESET  = "\u001B[0m";

    private final List<AlertRecord> alertHistory;
    private final DateTimeFormatter formatter;

    public AlertModule() {
        this.alertHistory = new ArrayList<>();
        this.formatter    = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss");
    }

    /**
     * Issues an appropriate alert based on the prediction result.
     *
     * @param url    the URL that was analyzed
     * @param result "PHISHING" or "SAFE"
     */
    public void issueAlert(String url, String result) {
        String timestamp = LocalDateTime.now().format(formatter);
        AlertRecord record = new AlertRecord(url, result, timestamp);
        alertHistory.add(record);

        if ("PHISHING".equalsIgnoreCase(result)) {
            printPhishingAlert(url, timestamp);
        } else {
            printSafeAlert(url, timestamp);
        }
    }

    /**
     * Issues a detailed alert with a confidence score.
     */
    public void issueDetailedAlert(String url, String result, double confidence) {
        String timestamp = LocalDateTime.now().format(formatter);
        alertHistory.add(new AlertRecord(url, result, timestamp));

        if ("PHISHING".equalsIgnoreCase(result)) {
            printPhishingAlert(url, timestamp);
            System.out.printf("[ALERT MODULE] Confidence : %.1f%%%n", confidence * 100);
        } else {
            printSafeAlert(url, timestamp);
            System.out.printf("[ALERT MODULE] Confidence : %.1f%% (Safe)%n", (1 - confidence) * 100);
        }
    }

    /** Prints a PHISHING danger alert. */
    private void printPhishingAlert(String url, String timestamp) {
        System.out.println();
        System.out.println(ANSI_RED + ANSI_BOLD);
        System.out.println("  ╔══════════════════════════════════════════════╗");
        System.out.println("  ║  ⚠  PHISHING DETECTED — DO NOT VISIT!  ⚠   ║");
        System.out.println("  ╠══════════════════════════════════════════════╣");
        System.out.println("  ║  URL   : " + truncate(url, 38) + " ║");
        System.out.println("  ║  Time  : " + timestamp + "           ║");
        System.out.println("  ╚══════════════════════════════════════════════╝");
        System.out.println(ANSI_RESET);
        printPhishingTips();
    }

    /** Prints a SAFE confirmation message. */
    private void printSafeAlert(String url, String timestamp) {
        System.out.println();
        System.out.println(ANSI_GREEN + ANSI_BOLD);
        System.out.println("  ╔══════════════════════════════════════════════╗");
        System.out.println("  ║  ✔  URL APPEARS SAFE — Proceed with care   ║");
        System.out.println("  ╠══════════════════════════════════════════════╣");
        System.out.println("  ║  URL   : " + truncate(url, 38) + " ║");
        System.out.println("  ║  Time  : " + timestamp + "           ║");
        System.out.println("  ╚══════════════════════════════════════════════╝");
        System.out.println(ANSI_RESET);
    }

    /** Prints safety tips when a phishing URL is detected. */
    private void printPhishingTips() {
        System.out.println(ANSI_YELLOW + "[SAFETY TIPS]" + ANSI_RESET);
        System.out.println("  1. Do NOT enter your personal or financial information.");
        System.out.println("  2. Do NOT click any links on the page.");
        System.out.println("  3. Report this URL to your IT department or browser.");
        System.out.println("  4. Check the URL carefully for misspellings (e.g., paypa1.com).");
        System.out.println("  5. Always verify HTTPS and the correct domain before logging in.");
        System.out.println();
    }

    /** Prints the full alert log for this session. */
    public void printAlertHistory() {
        System.out.println("\n========== SESSION ALERT HISTORY ==========");
        if (alertHistory.isEmpty()) {
            System.out.println("  No alerts recorded yet.");
        } else {
            for (AlertRecord rec : alertHistory) {
                String color = "PHISHING".equals(rec.result) ? ANSI_RED : ANSI_GREEN;
                System.out.println(color
                    + String.format("  [%s] %-10s %s", rec.timestamp, rec.result, rec.url)
                    + ANSI_RESET);
            }
        }
        System.out.println("===========================================");
    }

    /** Returns total number of phishing alerts issued this session. */
    public long getPhishingAlertCount() {
        return alertHistory.stream().filter(r -> "PHISHING".equals(r.result)).count();
    }

    /** Returns total number of safe alerts issued this session. */
    public long getSafeAlertCount() {
        return alertHistory.stream().filter(r -> "SAFE".equals(r.result)).count();
    }

    /** Truncates a string to maxLen, padding with spaces to reach maxLen. */
    private String truncate(String s, int maxLen) {
        if (s.length() > maxLen) s = s.substring(0, maxLen - 3) + "...";
        return String.format("%-" + maxLen + "s", s);
    }

    // ---- Inner record class ----

    /** Represents a single alert record in the session log. */
    public static class AlertRecord {
        public final String url;
        public final String result;
        public final String timestamp;

        public AlertRecord(String url, String result, String timestamp) {
            this.url       = url;
            this.result    = result;
            this.timestamp = timestamp;
        }
    }
}
