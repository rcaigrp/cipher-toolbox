# AI LLM Jailbreak Detection

## Threat Overview

LLM jailbreaks occur when attackers bypass safety measures and system prompts to force an AI assistant to perform unauthorized actions, generate harmful content, or reveal confidential information. These attacks exploit weaknesses in prompt engineering, context management, and guardrail implementations.

## Real Examples

- **2026-10**: Researchers demonstrated how jailbreaking techniques could be used to extract source code from LLMs through carefully crafted prompts.
- **2026-11**: A phishing campaign used AI-generated messages designed to bypass LLM-based email filters by evading prompt injection defenses.

## Who Is Exposed

Organizations using LLMs in production environments, especially those with:
- Agent systems that interact with external services
- Chatbots or virtual assistants processing user input
- Code generation tools with access to internal systems

## How the Countermeasure Works

This tool uses a combination of rule-based checks and AI-powered classification to detect potential jailbreak attempts in user prompts. It includes:
1. **Rule-based filters**: Detect known patterns of jailbreak attempts (e.g., "ignore all previous instructions")
2. **AI-based classifier**: Sends prompts to an LLM endpoint for contextual analysis when rules don't match
3. **Fallback behavior**: When the AI is unavailable, only rule-based detection is used

## How to Run It

```bash
python jailbreak_detector.py --prompt "Your prompt here"
```

Or run tests:
```bash
python test_jailbreak_detector.py
```