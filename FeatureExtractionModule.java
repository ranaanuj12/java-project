package com.phishing.feature;

import com.phishing.url.URLProcessingModule;

import java.net.MalformedURLException;
import java.net.URL;
import java.util.regex.Pattern;

/**
 * MODULE 3: Feature Extraction Module
 * Extracts numerical features from a processed URL.
 * These features are passed to the ML model for phishing detection.
 *
 * Feature Vector (10 features):
 *   [0]  URL length
 *   [1]  Number of dots in domain
 *   [2]  Number of hyphens
 *   [3]  Has IP address as domain (0 or 1)
 *   [4]  Uses HTTPS (1) or HTTP (0)
 *   [5]  Number of special characters (@, !, =, ?)
 *   [6]  Number of subdomains
 *   [7]  Presence of suspicious keywords
 *   [8]  Path depth (number of '/' in path)
 *   [9]  Query parameter count
 */
public class FeatureExtractionModule {

    private static final int FEATURE_COUNT = 10;

    // Regex for IP-based URL detection
    private static final Pattern IP_PATTERN = Pattern.compile(
        "(\\d{1,3}\\.){3}\\d{1,3}"
    );

    // Suspicious keywords commonly found in phishing URLs
    private static final String[] SUSPICIOUS_KEYWORDS = {
        "login", "signin", "secure", "account", "update", "verify",
        "banking", "paypal", "ebay", "amazon", "confirm", "password",
        "free", "lucky", "winner", "click", "prize", "suspend"
    };

    private final URLProcessingModule urlProcessor;

    public FeatureExtractionModule() {
        this.urlProcessor = new URLProcessingModule();
    }

    /**
     * Extracts a feature vector from the given URL.
     *
     * @param url processed URL string
     * @return double array of features
     */
    public double[] extract(String url) {
        double[] features = new double[FEATURE_COUNT];

        features[0] = extractURLLength(url);
        features[1] = extractDotCount(url);
        features[2] = extractHyphenCount(url);
        features[3] = hasIPAddress(url) ? 1.0 : 0.0;
        features[4] = urlProcessor.usesHTTPS(url) ? 1.0 : 0.0;
        features[5] = extractSpecialCharCount(url);
        features[6] = urlProcessor.countSubdomains(url);
        features[7] = hasSuspiciousKeyword(url) ? 1.0 : 0.0;
        features[8] = extractPathDepth(url);
        features[9] = extractQueryParamCount(url);

        return features;
    }

    /** Returns a readable summary string of features. */
    public String featureSummary(double[] features) {
        String[] labels = {
            "URL_Length", "Dot_Count", "Hyphen_Count", "Has_IP",
            "HTTPS", "Special_Chars", "Subdomains", "Suspicious_Keyword",
            "Path_Depth", "Query_Params"
        };

        StringBuilder sb = new StringBuilder("\n");
        for (int i = 0; i < features.length; i++) {
            sb.append(String.format("   %-22s: %.0f%n", labels[i], features[i]));
        }
        return sb.toString();
    }

    // ---- Individual Feature Extraction Methods ----

    /** Feature 0: Total URL length */
    public int extractURLLength(String url) {
        return url.length();
    }

    /** Feature 1: Count of dots in domain */
    public int extractDotCount(String url) {
        String domain = urlProcessor.extractDomain(url);
        return (int) domain.chars().filter(c -> c == '.').count();
    }

    /** Feature 2: Count of hyphens in domain */
    public int extractHyphenCount(String url) {
        String domain = urlProcessor.extractDomain(url);
        return (int) domain.chars().filter(c -> c == '-').count();
    }

    /** Feature 3: Detects if domain is an IP address */
    public boolean hasIPAddress(String url) {
        String domain = urlProcessor.extractDomain(url);
        return IP_PATTERN.matcher(domain).matches();
    }

    /** Feature 5: Count special characters that may indicate obfuscation */
    public int extractSpecialCharCount(String url) {
        int count = 0;
        for (char c : url.toCharArray()) {
            if (c == '@' || c == '!' || c == '=' || c == '?' || c == '%' || c == '~') {
                count++;
            }
        }
        return count;
    }

    /** Feature 7: Checks for suspicious phishing-related keywords */
    public boolean hasSuspiciousKeyword(String url) {
        String lowerURL = url.toLowerCase();
        for (String keyword : SUSPICIOUS_KEYWORDS) {
            if (lowerURL.contains(keyword)) return true;
        }
        return false;
    }

    /** Feature 8: Counts path depth (number of '/' in path) */
    public int extractPathDepth(String url) {
        try {
            String path = new URL(url).getPath();
            if (path == null || path.isEmpty()) return 0;
            return (int) path.chars().filter(c -> c == '/').count();
        } catch (MalformedURLException e) {
            return 0;
        }
    }

    /** Feature 9: Count of query parameters */
    public int extractQueryParamCount(String url) {
        String query = urlProcessor.extractQuery(url);
        if (query.isEmpty()) return 0;
        return query.split("&").length;
    }

    /** Returns total number of features in the vector. */
    public int getFeatureCount() {
        return FEATURE_COUNT;
    }

    /** Returns feature names for display/reporting. */
    public String[] getFeatureNames() {
        return new String[]{
            "URL Length", "Dot Count", "Hyphen Count", "Has IP Address",
            "Uses HTTPS", "Special Char Count", "Subdomain Count",
            "Suspicious Keyword", "Path Depth", "Query Param Count"
        };
    }
}
