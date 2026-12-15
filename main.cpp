
#include <bits/stdc++.h>
using namespace std;

struct PortInfo
{
    string address;
    string process;
    int port;
    int pid;
    string risk;
};

map<int, string> processMap;
PortInfo ports[1000];
int total = 0;

// Extract port number
int getPort(string address) {
    size_t pos = address.rfind(':');

    if (pos == string::npos)
        return -1;

    try {
        return stoi(address.substr(pos + 1));
    }
    catch (...) {
        return -1;
    }
}

// Check localhost
bool isLocalhost(string address) {
    return address.find("127.") == 0 ||
           address.find("[::1]") == 0;
}

// Classify risk
string analyzeRisk(string address, int port) {
    if (isLocalhost(address))
        return "LOW";

    return "REVIEW";
}

//risk reason
string getRiskReason(int port, string address)
{
    if (isLocalhost(address))
        return "Service is bound to localhost only";

    if (port == 135)
        return "Windows RPC service requires exposure review";

    if (port == 139)
        return "NetBIOS service may be accessible on the network";

    if (port == 445)
        return "SMB service may allow network file sharing";

    if (port == 3389)
        return "Remote Desktop may allow remote connections";

    if (address == "0.0.0.0" || address == "[::]")
        return "Service is listening on all network interfaces";

    return "Network-facing service requires manual review";
}

string getRecommendation(int port, string address)
{
    if (isLocalhost(address))
        return "Verify whether the service is required";

    if (port == 135 || port == 139 || port == 445)
        return "Check Windows Firewall and restrict access to trusted networks";

    if (port == 3389)
        return "Disable Remote Desktop if unused and restrict authorized access";

    return "Verify the application and review its firewall permissions";
}

// Collect process information
void collectProcesses() {
    processMap.clear();

    system("tasklist /FO CSV /NH > processes.txt");

    ifstream file("processes.txt");
    string line;

    while (getline(file, line)) {
        stringstream ss(line);
        string name, pid;

        getline(ss, name, ',');
        getline(ss, pid, ',');

        if (!name.empty() && !pid.empty()) {
            name = name.substr(1, name.size() - 2);
            pid.erase(0, pid.find_first_not_of("\" "));

            size_t end = pid.find('"');
            pid = pid.substr(0, end);

            try {
                processMap[stoi(pid)] = name;
            }
            catch (...) {
                continue;
            }
        }
    }

    file.close();
}

void backupPreviousSnapshot()
{
    ifstream source("PortGuard_Current.csv");

    if (!source)
        return;

    ofstream previous("PortGuard_Previous.csv");
    previous << source.rdbuf();
}

void saveCurrentSnapshot()
{
    ofstream file("PortGuard_Current.csv");

    for (int i = 0; i < total; i++)
    {
        file << ports[i].address << "|"
             << ports[i].port << "|"
             << ports[i].pid << "\n";
    }

    file.close();
}

set<string> loadSnapshot(string filename)
{
    set<string> entries;
    ifstream file(filename);
    string line;

    while (getline(file, line))
    {
        if (!line.empty())
            entries.insert(line);
    }

    return entries;
}

string getCurrentTimestamp()
{
    time_t now = time(0);
    tm *localTime = localtime(&now);

    stringstream ss;
    ss << put_time(localTime, "%Y-%m-%d %H:%M:%S");

    return ss.str();
}

// PortGuard_History.csv to store all scans.
void saveScanHistory()
{
    if (total == 0)
        return;

    ifstream check("PortGuard_History.csv");
    bool fileExists = check.good();
    check.close();

    ofstream file("PortGuard_History.csv", ios::app);

    if (!file)
    {
        cout << "\nUnable to save scan history.\n";
        return;
    }

    if (!fileExists)
        file << "Scan Time,Address,Port,PID,Process,Risk\n";

    string timestamp = getCurrentTimestamp();

    for (int i = 0; i < total; i++)
    {
        file << timestamp << ","
             << ports[i].address << ","
             << ports[i].port << ","
             << ports[i].pid << ","
             << ports[i].process << ","
             << ports[i].risk << "\n";
    }

    file.close();

    cout << "\nScan history saved successfully!\n";
}

// Scan ports
void scanPorts() {
    backupPreviousSnapshot();
    total = 0;

    int result = system("netstat -ano | findstr LISTENING > ports.txt");

if (result != 0)
{
    cout << "\nError: Port scanning command failed!\n";
    return;
}
    collectProcesses();

    ifstream file("ports.txt");
    if (!file.is_open())
{
    cout << "\nError: Unable to open ports.txt!\n";
    return;
}
    string line;

    while (getline(file, line) && total < 1000) {
        string protocol, local, remote, state;
        int pid;

        stringstream ss(line);

        if (!(ss >> protocol >> local >> remote >> state >> pid))
            continue;

        if (state != "LISTENING")
            continue;

        int port = getPort(local);

        if (port == -1)
            continue;

        ports[total].address = local;
        ports[total].port = port;
        ports[total].pid = pid;

        ports[total].process = "Unknown";

        if (processMap.find(pid) != processMap.end())
            ports[total].process = processMap[pid];

        ports[total].risk = analyzeRisk(local, port);

        total++;
    }

    file.close();

    cout << "\nScan completed successfully!\n";
    cout << "Listening entries found: " << total << endl;
    saveCurrentSnapshot();
    saveScanHistory();
}

// Display port details
void viewDetails() {
    if (total == 0)
    {
        cout << "\nPlease scan ports first.\n";
        return;
    }

    cout << "\n";
    cout << left << setw(24) << "ADDRESS"
         << setw(9) << "PORT"
         << setw(10) << "PID"
         << setw(12) << "RISK"
         << "PROCESS\n";

    cout << "---------------------------------------------------------------\n";

    for (int i = 0; i < total; i++) {
        cout << left << setw(24) << ports[i].address
             << setw(9) << ports[i].port
             << setw(10) << ports[i].pid
             << setw(12) << ports[i].risk
             << ports[i].process << endl;
    }
}

string getServiceName(int port)
{
    switch (port)
    {
        case 20: return "FTP Data";
        case 21: return "FTP";
        case 22: return "SSH";
        case 23: return "Telnet";
        case 25: return "SMTP";
        case 53: return "DNS";
        case 67: return "DHCP";
        case 68: return "DHCP";
        case 80: return "HTTP";
        case 110: return "POP3";
        case 123: return "NTP";
        case 135: return "Microsoft RPC";
        case 137: return "NetBIOS Name Service";
        case 138: return "NetBIOS Datagram";
        case 139: return "NetBIOS Session";
        case 143: return "IMAP";
        case 161: return "SNMP";
        case 389: return "LDAP";
        case 443: return "HTTPS";
        case 445: return "SMB";
        case 1433: return "Microsoft SQL Server";
        case 3306: return "MySQL";
        case 3389: return "Remote Desktop";
        case 5432: return "PostgreSQL";
        case 5900: return "VNC";
        case 8080: return "HTTP Alternate";
        case 8443: return "HTTPS Alternate";

        default: return "Unknown / Other";
    }
}

// Analyze risks

void analyzePorts()
{
    if (total == 0)
    {
        cout << "\nPlease scan ports first.\n";
        return;
    }

    cout << "\n========== INTELLIGENT RISK ANALYSIS ==========\n";

    for (int i = 0; i < total; i++)
    {
        cout << "\nPort: " << ports[i].port;
        cout << "\nService: " << getServiceName(ports[i].port);
        cout << "\nProcess: " << ports[i].process;
        cout << "\nAddress: " << ports[i].address;
        cout << "\nRisk: " << ports[i].risk;

        cout << "\nReason: "
             << getRiskReason(ports[i].port, ports[i].address);

        cout << "\nRecommendation: "
             << getRecommendation(ports[i].port, ports[i].address);

        cout << "\n----------------------------------------------\n";
    }
}

// Generate CSV report

void generateReport()
{
    if (total == 0)
    {
        cout << "\nPlease scan ports first.\n";
        return;
    }

    ofstream file("PortGuard_Report.csv");

    if (!file)
    {
        cout << "\nError creating report!\n";
        return;
    }

    file << "Address,Port,Service,PID,Process,Risk,Risk Reason,Recommendation\n";

    for (int i = 0; i < total; i++)
    {
        file << ports[i].address << ","
             << ports[i].port << ","
             << getServiceName(ports[i].port) << ","
             << ports[i].pid << ","
             << ports[i].process << ","
             << ports[i].risk << ","
             << "\"" << getRiskReason(ports[i].port, ports[i].address) << "\","
             << "\"" << getRecommendation(ports[i].port, ports[i].address) << "\"\n";
    }

    file.close();

    cout << "\nSecurity report generated successfully!";
    cout << "\nFile: PortGuard_Report.csv\n";
}

void generateReviewReport()
{
    if (total == 0)
    {
        cout << "\nPlease scan ports first!\n";
        return;
    }

    ofstream file("PortGuard_Review_Report.csv");

    if (!file.is_open())
    {
        cout << "\nError creating review report!\n";
        return;
    }

    file << "Address,Port,Service,PID,Process,Risk,Risk Reason,Recommendation\n";

    int count = 0;

    for (int i = 0; i < total; i++)
    {
        if (ports[i].risk == "REVIEW")
        {
            file << ports[i].address << ","
                 << ports[i].port << ","
                 << getServiceName(ports[i].port) << ","
                 << ports[i].pid << ","
                 << ports[i].process << ","
                 << ports[i].risk << ","
                 << getRiskReason(ports[i].port, ports[i].address) << ","
                 << getRecommendation(ports[i].port, ports[i].address)
                 << "\n";

            count++;
        }
    }

    file.close();

    cout << "\nReview report generated successfully!\n";
    cout << "Entries exported: " << count << "\n";
    cout << "File: PortGuard_Review_Report.csv\n";
}

// Display summary

void viewSummary()
{
    if (total == 0)
    {
        cout << "\nPlease scan ports first.\n";
        return;
    }

    int low = 0, review = 0;
    int known = 0, unknown = 0;

    set<int> uniquePorts;
    map<int, int> portFrequency;

    for (int i = 0; i < total; i++)
    {
        uniquePorts.insert(ports[i].port);
        portFrequency[ports[i].port]++;

        if (ports[i].risk == "LOW")
            low++;
        else
            review++;

        if (getServiceName(ports[i].port) == "Unknown / Other")
            unknown++;
        else
            known++;
    }

    int mostCommonPort = -1;
    int highestFrequency = 0;

    for (auto p : portFrequency)
    {
        if (p.second > highestFrequency)
        {
            highestFrequency = p.second;
            mostCommonPort = p.first;
        }
    }

    cout << "\n========== PORTGUARD SECURITY DASHBOARD ==========\n";

    cout << "\nTotal Listening Entries : " << total;
    cout << "\nUnique Port Numbers     : " << uniquePorts.size();

    cout << "\n\n---------- RISK STATISTICS ----------\n";

    cout << "LOW Entries             : " << low;
    cout << "\nREVIEW Entries          : " << review;

    cout << fixed << setprecision(2);

    cout << "\nLOW Percentage          : "
         << (low * 100.0 / total) << "%";

    cout << "\nREVIEW Percentage       : "
         << (review * 100.0 / total) << "%";

    cout << "\n\n---------- SERVICE STATISTICS ----------\n";

    cout << "Known Service Associations : " << known;
    cout << "\nUnknown Service Associations : " << unknown;

    cout << "\n\n---------- PORT STATISTICS ----------\n";

    if (mostCommonPort != -1)
    {
        cout << "Most Frequent Port : " << mostCommonPort;
        cout << "\nService            : " << getServiceName(mostCommonPort);
        cout << "\nOccurrences        : " << highestFrequency;
    }

    cout << "\n\n==================================================\n";
}

void searchAndFilter()
{
    if (total == 0)
    {
        cout << "\nPlease scan ports first.\n";
        return;
    }

    int choice, value;
    string name;
    bool found = false;

    cout << "\n========== SEARCH & FILTER ==========\n";
    cout << "1. Search by Port Number\n";
    cout << "2. Search by Process Name\n";
    cout << "3. Search by PID\n";
    cout << "4. Show REVIEW Entries\n";
    cout << "5. Show LOW Entries\n";
    cout << "Enter choice: ";
    cin >> choice;

    if (choice == 1 || choice == 3)
    {
        cout << "Enter value: ";
        cin >> value;
    }
    else if (choice == 2)
    {
        cout << "Enter process name: ";
        cin >> name;
    }

    for (int i = 0; i < total; i++)
    {
        bool match = false;

        if (choice == 1 && ports[i].port == value)
            match = true;
        else if (choice == 2 && ports[i].process.find(name) != string::npos)
            match = true;
        else if (choice == 3 && ports[i].pid == value)
            match = true;
        else if (choice == 4 && ports[i].risk == "REVIEW")
            match = true;
        else if (choice == 5 && ports[i].risk == "LOW")
            match = true;

        if (match)
        {
            found = true;

            cout << "\nPort: " << ports[i].port;
            cout << "\nService: " << getServiceName(ports[i].port);
            cout << "\nAddress: " << ports[i].address;
            cout << "\nProcess: " << ports[i].process;
            cout << "\nPID: " << ports[i].pid;
            cout << "\nRisk: " << ports[i].risk;
            cout << "\n---------------------------------\n";
        }
    }

    if (!found)
        cout << "\nNo matching entries found.\n";
}

void compareScans()
{
    ifstream file("PortGuard_History.csv");

    if (!file)
    {
        cout << "\nNo scan history available.\n";
        return;
    }

    map<string, set<string>> scanData;
    string line;

    getline(file, line); // Skip header

    while (getline(file, line))
    {
        stringstream ss(line);

        string timestamp, address, port, pid;

        getline(ss, timestamp, ',');
        getline(ss, address, ',');
        getline(ss, port, ',');
        getline(ss, pid, ',');

        if (!timestamp.empty())
        {
            string entry = address + "|" + port + "|" + pid;
            scanData[timestamp].insert(entry);
        }
    }

    file.close();

    if (scanData.size() < 2)
    {
        cout << "\nAt least two scans with different timestamps are required.\n";
        return;
    }

    auto latest = scanData.rbegin();
    auto previous = next(latest);

    set<string> newEntries;
    set<string> disappearedEntries;

    for (string entry : latest->second)
    {
        if (previous->second.find(entry) == previous->second.end())
            newEntries.insert(entry);
    }

    for (string entry : previous->second)
    {
        if (latest->second.find(entry) == latest->second.end())
            disappearedEntries.insert(entry);
    }

    cout << "\n========== SCAN COMPARISON ==========\n";

    cout << "\nPrevious Scan: " << previous->first;
    cout << "\nLatest Scan: " << latest->first;

    cout << "\n\nNew Listening Entries:\n";

    if (newEntries.empty())
        cout << "No new entries detected.\n";

    for (string entry : newEntries)
        cout << "+ " << entry << endl;

    cout << "\nDisappeared Entries:\n";

    if (disappearedEntries.empty())
        cout << "No disappeared entries detected.\n";

    for (string entry : disappearedEntries)
        cout << "- " << entry << endl;

    int unchanged = latest->second.size() - newEntries.size();

    cout << "\nUnchanged Entries: " << unchanged;
    cout << "\n=====================================\n";
}

void viewScanHistory()
{
    ifstream file("PortGuard_History.csv");

    if (!file)
    {
        cout << "\nNo scan history available.\n";
        return;
    }

    string line;
    map<string, int> scanCount;

    getline(file, line); // Skip header

    while (getline(file, line))
    {
        stringstream ss(line);
        string timestamp;

        getline(ss, timestamp, ',');

        if (!timestamp.empty())
            scanCount[timestamp]++;
    }

    file.close();

    if (scanCount.empty())
    {
        cout << "\nNo previous scans found.\n";
        return;
    }

    cout << "\n========== SCAN HISTORY ==========\n";

    int number = 1;

    for (auto scan : scanCount)
    {
        cout << "\nScan " << number++;
        cout << "\nDate and Time: " << scan.first;
        cout << "\nListening Entries: " << scan.second << endl;
    }

    cout << "\n==================================\n";
}

int getValidChoice()
{
    int choice;

    while (true)
    {
        cout << "\nEnter your choice: ";

        if (cin >> choice)
        {
            return choice;
        }

        cout << "Invalid input! Please enter a number.\n";

        cin.clear();
        cin.ignore(numeric_limits<streamsize>::max(), '\n');
    }
}

// Main menu
int main()
{
    int choice;

    do
    {
        cout << "\n====================================\n";
        cout << "          PORTGUARD v1.0\n";
        cout << "     PORT INVENTORY SYSTEM\n";
        cout << "====================================\n";

        cout << "1. Scan Listening Ports\n";
        cout << "2. View Port and Process Details\n";
        cout << "3. Analyze Port Risks\n";
        cout << "4. Generate Security Report\n";
        cout << "5. View Scan Summary\n";
        cout << "6. Search and Filter Ports\n";
        cout << "7. Compare Scans\n";
        cout << "8. View Scan History\n";
        cout << "9. Generate Review Report\n";
        cout << "10. Exit\n";

        cout << "\nEnter your choice: ";

        if (!(choice = getValidChoice()))
        {
            cin.clear();
            cin.ignore(10000, '\n');
            cout << "\nInvalid input! Enter a number.\n";
            continue;
        }

        switch (choice)
        {
            case 1:
                scanPorts();
                break;

            case 2:
                viewDetails();
                break;

            case 3:
                analyzePorts();
                break;

            case 4:
                generateReport();
                break;

            case 5:
                viewSummary();
                break;

            case 6:
                searchAndFilter();
                break;

            case 7:
                compareScans();
                break;

            case 8:
                viewScanHistory();
                break;
            
            case 9:
                generateReviewReport();
                break;

            case 10:
                cout << "\nThank you for using PortGuard!\n";
                break;

            default:
                cout << "\nInvalid choice! Try again.\n";
        }
    } 
    while (choice != 10);

    return 0;
}
