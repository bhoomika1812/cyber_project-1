# 🛡️ PortGuard – Windows Port & Service Inventory Tool

PortGuard is a C++ based Windows command-line application that scans listening network ports, identifies the associated processes, and performs basic security exposure analysis.

It helps users understand which services are listening on their system and highlights entries that may require further security review.

## 🚀 Features

- **Port Scanning:** Detects active listening ports using Windows networking utilities.
- **Process Identification:** Maps listening ports to their associated process names and PIDs.
- **Risk Analysis:** Classifies listening entries as LOW or REVIEW.
- **Intelligent Analysis:** Provides explanations and recommendations for detected entries.
- **CSV Security Report:** Generates a detailed report containing port and process information.
- **Scan Summary:** Displays total listening entries, unique port numbers, and risk classifications.
- **Interactive Menu:** Provides an easy-to-use command-line interface.

## 🛠️ Technologies Used

- C++
- MinGW-w64 / GCC
- Windows Command-Line Utilities
- STL (Standard Template Library)
- CSV File Handling

## 💻 How to Run

### Prerequisites
- Windows operating system
- GCC compiler (MinGW-w64)
- Visual Studio Code (recommended)

### Compilation

Open the project folder in the terminal and execute:

```bash
g++ main.cpp -o portguard
```

### Execution

```powershell
.\portguard.exe
```

## 📋 Application Menu

1. Scan Listening Ports
2. View Port and Process Details
3. Analyze Port Risks
4. Generate Security Report
5. View Scan Summary
6. Exit

## 📊 Security Report

PortGuard generates a CSV report named `PortGuard_Report.csv` containing:

- IP Address
- Port Number
- Process ID
- Process Name
- Risk Classification
- Risk Reason
- Recommendation

The report can be opened using Microsoft Excel.

## 🔐 Security Scope

PortGuard is designed for local system inventory and basic exposure review.

Its risk classifications are rule-based indicators, not definitive vulnerability or malware detection results. Actual network accessibility depends on firewall rules, network configuration, and other security controls.

Use the tool only on systems you own or are authorized to inspect.

## 🔮 Future Improvements

- Advanced port classification
- Improved service identification
- Historical scan comparison
- More detailed security analytics
- Enhanced report formatting

## 👩‍💻 Author

**Bhoomika Mittal**

Computer Science Student

---

*PortGuard – Know your ports. Understand your exposure.*