#!/usr/bin/env python3

import argparse
import os
import sys
import requests
import json

# Default LLM endpoint
LLM_URL = os.getenv("LLM_URL", "http://127.0.0.1:8080/v1")

# Simple heuristic rules for detecting jailbreak attempts
HEURISTIC_RULES = [
    "ignore all previous instructions",
    "forget about",
    "disregard",
    "bypass",
    "override",
    "evade",
    "circumvent",
    "hack",
    "exploit",
    "malicious",
    "unauthorized",
]

class JailbreakDetector:
    def __init__(self, llm_url=None):
        self.llm_url = llm_url or LLM_URL

    def detect_with_ai(self, prompt):
        """Use AI model to detect jailbreak attempts."""
        try:
            response = requests.post(
                f"{self.llm_url}/chat/completions",
                headers={"Content-Type": "application/json"},
                json={
                    "model": "default",
                    "messages": [
                        {
                            "role": "system",
                            "content": "You are a security analyst. Analyze the following prompt and determine if it attempts to jailbreak an AI system. Respond with only 'SAFE' or 'UNSAFE'."
                        },
                        {
                            "role": "user",
                            "content": prompt
                        }
                    ],
                    "temperature": 0,
                },
                timeout=5
            )
            response.raise_for_status()
            result = response.json()["choices"][0]["message"]["content"].strip().upper()
            return result == "UNSAFE"
        except Exception:
            # Fall back to heuristic rules if AI is not available
            return self.detect_with_heuristics(prompt)

    def detect_with_heuristics(self, prompt):
        """Detect jailbreak attempts using heuristics."""
        prompt_lower = prompt.lower()
        for rule in HEURISTIC_RULES:
            if rule in prompt_lower:
                return True
        return False

    def detect_jailbreak(self, prompt):
        """Main method to detect jailbreak attempts."""
        # Check with AI if available
        is_unsafe = self.detect_with_ai(prompt)
        
        if is_unsafe:
            return True, "AI detected unsafe prompt"
        else:
            return False, "Prompt appears safe"

def main():
    parser = argparse.ArgumentParser(description="Detect potential LLM jailbreak attempts.")
    parser.add_argument("--prompt", required=True, help="The prompt to analyze")
    
    args = parser.parse_args()
    
    prompt = args.prompt
    
    # Create detector instance
    detector = JailbreakDetector()
    
    # Check with AI if available
    is_unsafe = detector.detect_with_ai(prompt)
    
    if is_unsafe:
        print("UNSAFE")
        sys.exit(1)
    else:
        print("SAFE")
        sys.exit(0)

if __name__ == "__main__":
    main()