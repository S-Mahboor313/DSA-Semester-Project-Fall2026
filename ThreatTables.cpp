#include "ThreatTables.h"
#include <algorithm>
#include <cstdint>
#include <cstdio>
using namespace std;

time_t toEpochSeconds(const string &ts)
{
    tm t = {};
    int year = 0, mon = 0, day = 0, hour = 0, min = 0, sec = 0;

    if (sscanf(ts.c_str(), "%d-%d-%d %d:%d:%d", &year, &mon, &day, &hour, &min, &sec) == 6)
    {
        t.tm_year = year - 1900;
        t.tm_mon = mon - 1;
        t.tm_mday = day;
        t.tm_hour = hour;
        t.tm_min = min;
        t.tm_sec = sec;
        t.tm_isdst = -1;
        return mktime(&t);
    }
    return 0;
}

static int computeIPHash(const IP_Addr &ip, int tableSize)
{
    uint32_t packed = (static_cast<uint32_t>(ip.oct1) << 24) |
                      (static_cast<uint32_t>(ip.oct2) << 16) |
                      (static_cast<uint32_t>(ip.oct3) << 8) |
                      static_cast<uint32_t>(ip.oct4);

    return static_cast<int>((packed * 2654435761u) % static_cast<uint32_t>(tableSize));
}

ExploitNode::ExploitNode(const Log_Entry *entry)
{
    srcIP = entry->srcIP;
    exploitCount = 1;
    threatScore = entry->severity;
    maxSeverity = entry->severity;
    primaryAttack = entry->attackType;
    firstSeen = entry->timestamp;
    lastSeen = entry->timestamp;
    next = nullptr;
}

ExploitTable::ExploitTable()
{
    uniqueCount = 0;
    for (int i = 0; i < TABLE_SIZE; i++)
        buckets[i] = nullptr;
}

int ExploitTable::hashFunction(const IP_Addr &ip) const
{
    return computeIPHash(ip, TABLE_SIZE);
}

void ExploitTable::processEntry(const Log_Entry *entry)
{
    if (entry == nullptr || entry->severity <= 0)
        return;

    int idx = hashFunction(entry->srcIP);
    ExploitNode *curr = buckets[idx];

    while (curr != nullptr)
    {
        if (curr->srcIP == entry->srcIP)
        {
            curr->exploitCount++;
            curr->threatScore += entry->severity;
            curr->lastSeen = entry->timestamp;

            if (entry->severity > curr->maxSeverity)
            {
                curr->maxSeverity = entry->severity;
                curr->primaryAttack = entry->attackType;
            }
            return;
        }
        curr = curr->next;
    }

    ExploitNode *node = new ExploitNode(entry);
    node->next = buckets[idx];
    buckets[idx] = node;
    uniqueCount++;
}

ExploitTable::~ExploitTable()
{
    for (int i = 0; i < TABLE_SIZE; i++)
    {
        ExploitNode *curr = buckets[i];
        while (curr != nullptr)
        {
            ExploitNode *temp = curr;
            curr = curr->next;
            delete temp;
        }
    }
}

// --- FloodTable Implementation (Destination-Centric, All Surviving Logs) ---

FloodNode::FloodNode(const Log_Entry *entry, time_t epochSec)
{
    dstIP = entry->dstIP;
    totalRequests = 1;
    windowStart = epochSec;
    currentBurst = 1;
    peakBurst = 1;
    sourceTree = insert(nullptr, entry->srcIP);
    uniqueSources = 1;
    threatScore = 1 + (peakBurst * 5) + (uniqueSources * 3);
    firstSeen = entry->timestamp;
    lastSeen = entry->timestamp;
    next = nullptr;
}

FloodTable::FloodTable()
{
    uniqueCount = 0;
    for (int i = 0; i < TABLE_SIZE; i++)
        buckets[i] = nullptr;
}

int FloodTable::hashFunction(const IP_Addr &ip) const
{
    return computeIPHash(ip, TABLE_SIZE);
}

void FloodTable::processEntry(const Log_Entry *entry)
{
    if (entry == nullptr)
        return;

    time_t currSec = toEpochSeconds(entry->timestamp);
    int idx = hashFunction(entry->dstIP);
    FloodNode *curr = buckets[idx];

    while (curr != nullptr)
    {
        if (curr->dstIP == entry->dstIP)
        {
            curr->totalRequests++;
            curr->lastSeen = entry->timestamp;

            if (currSec - curr->windowStart <= WINDOW_SECONDS)
            {
                curr->currentBurst++;
                curr->peakBurst = max(curr->peakBurst, curr->currentBurst);
            }
            else
            {
                curr->windowStart = currSec;
                curr->currentBurst = 1;
            }

            if (!searchIP(curr->sourceTree, entry->srcIP))
            {
                curr->sourceTree = insert(curr->sourceTree, entry->srcIP);
                curr->uniqueSources++;
            }

            curr->threatScore = curr->totalRequests + (curr->peakBurst * 5) + (curr->uniqueSources * 3);
            return;
        }
        curr = curr->next;
    }

    FloodNode *node = new FloodNode(entry, currSec);
    node->next = buckets[idx];
    buckets[idx] = node;
    uniqueCount++;
}

FloodTable::~FloodTable()
{
    for (int i = 0; i < TABLE_SIZE; i++)
    {
        FloodNode *curr = buckets[i];
        while (curr != nullptr)
        {
            FloodNode *temp = curr;
            curr = curr->next;
            free_IP_Tree(temp->sourceTree);
            delete temp;
        }
    }
}

void aggregateTraffic(const Log_List &list, ExploitTable &exploits, FloodTable &floods)
{
    Log_Entry *curr = list.head;
    while (curr != nullptr)
    {
        floods.processEntry(curr);
        if (curr->severity > 0)
        {
            exploits.processEntry(curr);
        }
        curr = curr->next;
    }
}