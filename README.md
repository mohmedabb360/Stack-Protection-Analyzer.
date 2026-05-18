# Stack-Protection-Analyzer.

# Stack Protection Analyzer

## Overview
This project is an Object-Oriented Programming (OOP) based defensive malware analysis tool written in C++. It performs static analysis on Windows executable files (PE format) to detect the presence of Stack Protection mechanisms, specifically Stack Canaries (Security Cookies / GS Flag).

## Project Structure
- `Stack_Protection_Analyzer.cpp`: The core C++ source code utilizing OOP principles (Encapsulation, Inheritance, Polymorphism).
- `Stack_Analyzer_Report_EN.pdf`: The academic project report in English (IEEE format).
- `Stack_Analyzer_Report_TR.pdf`: The academic project report in Turkish (IEEE format).

## Features
- Parses Windows Portable Executable (PE) file headers (DOS Header, NT Headers).
- Analyzes the `Load Configuration Directory` to verify stack protection.
- Command-line interface for easy file scanning.

## How to Run
1. Compile the `.cpp` file using Visual Studio or any C++ compiler.
2. Run the executable.
3. Enter the full path of the target file you want to analyze (e.g., `C:\Windows\notepad.exe`).
4. Read the analysis report generated in the console.

---
**Author:** Mohammad Alsulibi
**Course:** Object-Oriented Programming (OOP)
**Institution:** Kastamonu University
