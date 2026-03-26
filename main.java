package com.phishing;

import com.phishing.ui.UserInterface;

/**
 * Main Entry Point - Phishing Detection System
 * Launches the User Interface which orchestrates all modules.
 */
public class Main {
    public static void main(String[] args) {
        System.out.println("==============================================");
        System.out.println("   PHISHING DETECTION SYSTEM - Starting...   ");
        System.out.println("==============================================");

        UserInterface ui = new UserInterface();
        ui.launch();
    }
}