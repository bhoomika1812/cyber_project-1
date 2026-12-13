
#include <iostream>
#include <fstream>
#include <sstream>
#include <string>
#include <map>
#include <iomanip>
using namespace std;

// Extract port number from local address
int getPort(string address)
{
    size_t pos = address.rfind(':');

    if (pos == string::npos)
        return -1;

    try
    {
        return stoi(address.substr(pos + 1));
    }
    catch (...)
    {
        return -1;
    }
}

// Identify whether address is localhost
bool isLocalhost(string address)
{
    return address.find("127.") == 0 ||
           address.find("[::1]") == 0;
}

// Identify potentially sensitive ports
string getPortDescription(int port)
{
    switch (port)
    {
        case 135: return "Windows RPC";
        case 139: return "NetBIOS";
        case 445: return "SMB";
        case 3389: return "Remote Desktop";
        case 5040: return "Application-specific";
        case 7680: return "Windows Delivery Optimization";
        default:
            if (port >= 49664 && port <= 65535)
                return "Dynamic/Private Port";

            return "Other Service";
    }
}

// Analyze listening address and port
string analyzeRisk(string address, int port)
{
    // Localhost services are not directly exposed
    if (isLocalhost(address))
        return "LOW";

    // Windows networking services need exposure review
    if (port == 135 || port == 139 ||
        port == 445 || port == 3389)
        return "REVIEW";

    // Wildcard addresses listen on all interfaces
    if (address.find("0.0.0.0") == 0 ||
        address.find("[::]") == 0)
        return "REVIEW";

    // Other network-interface addresses
    return "REVIEW";
}

int main()
{
    cout << "========================================\n";
    cout << "             PORTGUARD v1.0\n";
    cout << "       SECURITY ANALYSIS SYSTEM\n";
    cout << "========================================\n\n";

    system("netstat -ano | findstr LISTENING > ports.txt");
    system("tasklist /FO CSV /NH > processes.txt");

    // Store process information
    map<int, string> processMap;

    ifstream processFile("processes.txt");
    string line;

    while (getline(processFile, line))
    {
        stringstream ss(line);
        string name, pid;

        getline(ss, name, ',');
        getline(ss, pid, ',');

        if (!name.empty() && !pid.empty())
        {
            name = name.substr(1, name.size() - 2);
            pid.erase(0, pid.find_first_not_of("\" "));

            size_t end = pid.find('"');
            pid = pid.substr(0, end);

            try
            {
                processMap[stoi(pid)] = name;
            }
            catch (...)
            {
                continue;
            }
        }
    }

    processFile.close();

    // Read and analyze ports
    ifstream portFile("ports.txt");

    int total = 0;
    int low = 0;
    int review = 0;

    cout << left
         << setw(23) << "LOCAL ADDRESS"
         << setw(9) << "PORT"
         << setw(12) << "RISK"
         << "PROCESS\n";

    cout << "---------------------------------------------------------------\n";

    while (getline(portFile, line))
    {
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

        string risk = analyzeRisk(local, port);

        string processName = "Unknown";

        if (processMap.find(pid) != processMap.end())
            processName = processMap[pid];

        cout << left
             << setw(23) << local
             << setw(9) << port
             << setw(12) << risk
             << processName << endl;

        total++;

        if (risk == "LOW")
            low++;
        else
            review++;
    }

    portFile.close();

    // Display summary
    cout << "\n========================================\n";
    cout << "           SECURITY SUMMARY\n";
    cout << "========================================\n";

    cout << "Total listening entries : " << total << endl;
    cout << "Low exposure entries    : " << low << endl;
    cout << "Entries to review       : " << review << endl;

    cout << "\nNOTE: REVIEW does not mean malicious.\n";
    cout << "Investigate the service and its firewall rules.\n";

    cout << "\n========================================\n";
    cout << "       PORTGUARD SCAN COMPLETED\n";
    cout << "========================================\n";

    return 0;
}
