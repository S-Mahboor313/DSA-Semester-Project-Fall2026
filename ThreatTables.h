#ifndef THREAT_TABLES_H
#define THREAT_TABLES_H

#include "Allowed_IP.h"
#include "IP_Addr.h"
#include "Log_Entries.h"
#include <ctime>
#include <string>

class ExploitNode
{
public:
    IP_Addr srcIP;
    int exploitCount;
    int threatScore;
    int maxSeverity;
    std::string primaryAttack;
    std::string firstSeen;
    std::string lastSeen;
    ExploitNode *next;

    ExploitNode(const Log_Entry *entry);
};

class ExploitTable
{
public:
    static const int TABLE_SIZE = 257;
    ExploitNode *buckets[TABLE_SIZE];
    int uniqueCount;

    ExploitTable();
    int hashFunction(const IP_Addr &ip) const;
    void processEntry(const Log_Entry *entry);
    ~ExploitTable();
};

class FloodNode
{
public:
    IP_Addr dstIP;
    int totalRequests;
    std::time_t windowStart;
    int currentBurst;
    int peakBurst;
    IP_Node *sourceTree;
    int uniqueSources;
    int threatScore;
    std::string firstSeen;
    std::string lastSeen;
    FloodNode *next;

    FloodNode(const Log_Entry *entry, std::time_t epochSec);
};

class FloodTable
{
public:
    static const int TABLE_SIZE = 257;
    static const int WINDOW_SECONDS = 60;
    FloodNode *buckets[TABLE_SIZE];
    int uniqueCount;

    FloodTable();
    int hashFunction(const IP_Addr &ip) const;
    void processEntry(const Log_Entry *entry);
    ~FloodTable();
};

std::time_t toEpochSeconds(const std::string &ts);
void aggregateTraffic(const Log_List &list, ExploitTable &exploits, FloodTable &floods);

#endif