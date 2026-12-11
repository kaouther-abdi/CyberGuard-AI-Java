package com.cyberguard.ai.service;
public final class RiskScorer {
 private RiskScorer(){}
 public static String classify(int score){return score>=80?"CRITICAL":score>=60?"HIGH RISK":score>=35?"SUSPICIOUS":score>=15?"LOW RISK":"SAFE";}
 public static int cap(int score){return Math.min(100,Math.max(0,score));}
}
