#include "Filing.h"
#include <fstream>
using namespace std;

bool PopulateList(string fileName, Log_List &list)
{
    ifstream logFile(fileName);

    if (!logFile)
        return false;

    string logLine;

    while (getline(logFile, logLine))
    {
        if (!logLine.empty() && logLine.back() == '\r')
            logLine.pop_back();
        if (logLine.empty())
            continue;

        size_t p1 = logLine.find(" | ");
        if (p1 == string::npos)
            continue;

        size_t p2 = logLine.find(" | ", p1 + 3);
        if (p2 == string::npos)
            continue;

        size_t p3 = logLine.find(" | ", p2 + 3);
        if (p3 == string::npos)
            continue;

        size_t p4 = logLine.find(" | ", p3 + 3);
        if (p4 == string::npos)
            continue;

        string timestamp = logLine.substr(0, p1);
        string srcIP = logLine.substr(p1 + 3, p2 - (p1 + 3));
        string dstIP = logLine.substr(p2 + 3, p3 - (p2 + 3));
        string protocol = logLine.substr(p3 + 3, p4 - (p3 + 3));
        string payload = logLine.substr(p4 + 3);

        list.insertEntry(timestamp, srcIP, dstIP, protocol, payload);
    }

    logFile.close();

    return true;
}