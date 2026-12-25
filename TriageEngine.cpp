#include "Log_Entries.h"
#include "Filing.h"
#include "Allowed_IP.h"
#include "Signatures.h"
#include "ThreatTables.h"
#include "TriageReport.h"
#include <chrono>
#include <fstream>
#include <iostream>
#include <string>
#include <thread>
using namespace std;

int countLogEntries(const Log_List &list)
{
    int total = 0;
    Log_Entry *curr = list.head;
    while (curr != nullptr)
    {
        total++;
        curr = curr->next;
    }
    return total;
}

int countMaliciousEntries(const Log_List &list)
{
    int flagged = 0;
    Log_Entry *curr = list.head;
    while (curr != nullptr)
    {
        if (curr->severity > 0)
            flagged++;
        curr = curr->next;
    }
    return flagged;
}

void displayReportOnConsole(const string &reportFile)
{
    ifstream inFile(reportFile);
    if (!inFile)
    {
        cout << "[Error] Could not read " << reportFile << " for console display.\n";
        return;
    }

    cout << "\n";
    string line;
    while (getline(inFile, line))
    {
        cout << line << '\n';
    }
    inFile.close();
}

void pausePhase(int milliseconds = 350)
{
    cout.flush();
    this_thread::sleep_for(chrono::milliseconds(milliseconds));
}

void runTriagePipeline(const string &logFile, const string &allowFile, const string &sigFile, const string &reportFile)
{
    Log_List l1;
    IP_Node *root = nullptr;
    RuleTable rules;

    cout << "\n====================================================================================\n";
    cout << "                                STARTING DFIR TRIAGE                                \n";
    cout << "====================================================================================\n";

    cout << "[1/5] Ingesting traffic logs from '" << logFile << "'... ";
    pausePhase();
    if (!PopulateList(logFile, l1))
    {
        cout << "FAILED!\n[Error] Could not open log file: " << logFile << "\n";
        return;
    }
    int totalIngested = countLogEntries(l1);
    cout << "DONE\n";
    cout << "            -> " << totalIngested << " log entries read into memory.\n\n";

    cout << "[2/5] Scanning allowed IPs from '" << allowFile << "' & filtering noise... ";
    pausePhase();
    if (!populate_IP_Tree(allowFile, root))
    {
        cout << "FAILED!\n[Error] Could not open the file: " << allowFile << "\n";
        return;
    }
    removeAllowed(l1, root);
    free_IP_Tree(root);

    int remainingAfterFilter = countLogEntries(l1);
    int safeRemoved = totalIngested - remainingAfterFilter;
    cout << "DONE\n";
    cout << "            -> " << safeRemoved << " safe/allowed entries removed (" << remainingAfterFilter << " untrusted entries remaining).\n\n";

    cout << "[3/5] Reading signatures from '" << sigFile << "' & scanning payloads... ";
    pausePhase();
    if (!loadSignatures(sigFile, rules))
    {
        cout << "FAILED!\n[Error] Could not open signatures file: " << sigFile << "\n";
        return;
    }
    inspectPayloads(l1, rules);

    int maliciousCount = countMaliciousEntries(l1);
    int benignCount = remainingAfterFilter - maliciousCount;
    cout << "DONE\n";
    cout << "            -> " << rules.count << " signatures applied | "
         << maliciousCount << " malicious payloads flagged, "
         << benignCount << " benign entries.\n\n";

    cout << "[4/5] Analyzing exploit sources & volumetric flood targets... ";
    pausePhase();
    ExploitTable exploitTable;
    FloodTable floodTable;
    aggregateTraffic(l1, exploitTable, floodTable);
    cout << "DONE\n";
    cout << "            -> " << exploitTable.uniqueCount << " unique exploit source IPs and "
         << floodTable.uniqueCount << " unique destination targets tracked.\n\n";

    cout << "[5/5] Extracting top threats & sorting timeline... ";
    pausePhase();
    if (!generateIncidentReport(exploitTable, floodTable, reportFile, 10, 5, 5))
    {
        cout << "FAILED!\n[Error] Could not write report to: " << reportFile << "\n";
        return;
    }
    cout << "DONE\n";
    cout << "            -> Incident report written to '" << reportFile << "'.\n";

    displayReportOnConsole(reportFile);
}

int main()
{
    string allowFile = "setup_files/allowlist.txt";
    string sigFile = "setup_files/signatures.txt";
    string reportFile = "incident_report/incident_report.txt";

    while (true)
    {
        system("cls");
        cout << "\n====================================================================================\n";
        cout << "                   NETWORK DFIR LOG PARSER & THREAT TRIAGE ENGINE                   \n";
        cout << "====================================================================================\n";
        cout << "  Default Allowlist File : " << allowFile << "\n";
        cout << "  Default Signature File : " << sigFile << "\n";
        cout << "  Output Report File     : " << reportFile << "\n";
        cout << "------------------------------------------------------------------------------------\n";
        cout << "  1. Run Threat Analysis\n";
        cout << "  2. Change Default Allowlist / Signature Files\n";
        cout << "  3. Exit\n";
        cout << "====================================================================================\n";
        cout << "Select an option (1-3): ";

        string choice;
        if (!getline(cin, choice))
            break;

        if (choice == "1")
        {
            cout << "\nEnter target log file name / path: ";
            string logFile;
            getline(cin, logFile);

            if (logFile.empty())
            {
                cout << "[Warning] Log file name / path cannot be empty.\n";
                continue;
            }

            cout << "\nCurrent Configuration:\n";
            cout << "  * Allowlist File : " << allowFile << "\n";
            cout << "  * Signature File : " << sigFile << "\n";
            cout << "Do you want to change either of these files before starting? (y/N): ";

            string changeChoice;
            getline(cin, changeChoice);

            if (changeChoice == "y" || changeChoice == "Y")
            {
                cout << "Enter new allowlist file name / path (press Enter to keep '" << allowFile << "'): ";
                string newAllow;
                getline(cin, newAllow);
                if (!newAllow.empty())
                    allowFile = newAllow;

                cout << "Enter new signature file name / path (press Enter to keep '" << sigFile << "'): ";
                string newSig;
                getline(cin, newSig);
                if (!newSig.empty())
                    sigFile = newSig;
            }

            runTriagePipeline(logFile, allowFile, sigFile, reportFile);
        }
        else if (choice == "2")
        {
            cout << "\nEnter new allowlist file name / path (press Enter to keep '" << allowFile << "'): ";
            string newAllow;
            getline(cin, newAllow);
            if (!newAllow.empty())
                allowFile = newAllow;

            cout << "Enter new signature file name / path (press Enter to keep '" << sigFile << "'): ";
            string newSig;
            getline(cin, newSig);
            if (!newSig.empty())
                sigFile = newSig;

            cout << "[Updated] Default configuration saved.\n";
        }
        else if (choice == "3")
        {
            cout << "Exiting Threat Triage Engine.\n";
            break;
        }
        else
        {
            cout << "[Invalid Option] Please enter 1, 2, or 3.\n";
        }

        cout << "PRESS ENTER TO CONTINUE........";
        cin.get();
    }

    return 0;
}