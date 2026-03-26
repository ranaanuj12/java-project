//package com.phishing.url;

import java.net.MalformedURLException;
import java.net.URL;

/**
 * MODULE 2: URL Processing Module
 * Responsible for cleaning, normalizing, and validating URLs
 * before they are passed to the feature extraction module.
 */
public class URLProcessingModule {

    /**
     * Main processing entry point.
     * Cleans and normalizes the input URL string.
     *
     * @param rawURL the raw URL string from the user
     * @return a cleaned, normalized URL string
     */
    public String process(String rawURL) {
        if (rawURL == null || rawURL.isBlank()) {
            throw new IllegalArgumentException("[URL MODULE] URL cannot be null or empty.");
        }

        String url = rawURL.trim();

        // Step 1: Add scheme if missing
        url = addSchemeIfMissing(url);

        // Step 2: Convert to lowercase
        url = url.toLowerCase();

        // Step 3: Remove trailing slash
        url = removeTrailingSlash(url);

        // Step 4: Strip URL fragments (#section)
        url = stripFragment(url);

        System.out.println("[URL MODULE] Raw Input   : " + rawURL);
        System.out.println("[URL MODULE] Processed   : " + url);
        System.out.println("[URL MODULE] Is Valid    : " + isValidURL(url));
        System.out.println("[URL MODULE] Uses HTTPS  : " + usesHTTPS(url));
        System.out.println("[URL MODULE] Domain      : " + extractDomain(url));
        System.out.println("[URL MODULE] URL Length  : " + url.length());

        return url;
    }

    /**
     * Adds "http://" scheme if no scheme is present.
     */
    public String addSchemeIfMissing(String url) {
        if (!url.startsWith("http://") && !url.startsWith("https://")) {
            return "http://" + url;
        }
        return url;
    }

    /**
     * Removes a trailing slash from the URL.
     */
    public String removeTrailingSlash(String url) {
        if (url.endsWith("/")) {
            return url.substring(0, url.length() - 1);
        }
        return url;
    }

    /**
     * Strips the fragment portion (#...) from the URL.
     */
    public String stripFragment(String url) {
        int hashIndex = url.indexOf('#');
        return (hashIndex != -1) ? url.substring(0, hashIndex) : url;
    }

    /**
     * Validates whether the string is a well-formed URL.
     */
    public boolean isValidURL(String url) {
        try {
            new URL(url).toURI();
            return true;
        } catch (Exception e) {
            return false;
        }
    }

    /**
     * Checks if the URL uses HTTPS (more secure protocol).
     */
    public boolean usesHTTPS(String url) {
        return url.startsWith("https://");
    }

    /**
     * Extracts the domain/host from the URL.
     */
    public String extractDomain(String url) {
        try {
            return new URL(url).getHost();
        } catch (MalformedURLException e) {
            return "unknown";
        }
    }

    /**
     * Extracts the path component from the URL.
     */
    public String extractPath(String url) {
        try {
            return new URL(url).getPath();
        } catch (MalformedURLException e) {
            return "";
        }
    }

    /**
     * Extracts query parameters from the URL.
     */
    public String extractQuery(String url) {
        try {
            String query = new URL(url).getQuery();
            return (query != null) ? query : "";
        } catch (MalformedURLException e) {
            return "";
        }
    }

    /**
     * Counts the number of subdomains in the URL.
     */
    public int countSubdomains(String url) {
        String domain = extractDomain(url);
        if (domain.isEmpty() || domain.equals("unknown")) return 0;
        String[] parts = domain.split("\\.");
        return Math.max(0, parts.length - 2);
    }
}
