# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project
adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- Added the Agent Skill `skill/owasp-llm-checklist/`: instructions, reference tables for the ten patterns and ten questions, a report template and a standard-library scan script, with tests that check it against the package rules.
- Added `owasp_llm_checklist`: a static, stdlib-only checklist for the OWASP Top 10 for LLM Applications 2025 with ten pattern hints, ten human-answered questions, a bounded scanner and Markdown or JSON reports (`python -m owasp_llm_checklist scan|questions`).
- Initial project structure from the factory utility template.
