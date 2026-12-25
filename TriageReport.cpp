#include "TriageReport.h"
#include <fstream>
#include <iomanip>
using namespace std;

template <typename NodePtr>
static int partitionByFirstSeen(NodePtr *arr, int low, int high)
{
    string pivot = arr[high]->firstSeen;
    int i = low - 1;

    for (int j = low; j < high; j++)
    {
        if (arr[j]->firstSeen < pivot)
        {
            i++;
            NodePtr temp = arr[i];
            arr[i] = arr[j];
            arr[j] = temp;
        }
    }

    NodePtr temp = arr[i + 1];
    arr[i + 1] = arr[high];
    arr[high] = temp;
    return i + 1;
}

template <typename NodePtr>
static void quickSortChronological(NodePtr *arr, int low, int high)
{
    if (low < high)
    {
        int pi = partitionByFirstSeen(arr, low, high);
        quickSortChronological(arr, low, pi - 1);
        quickSortChronological(arr, pi + 1, high);
    }
}

bool generateIncidentReport(const ExploitTable &exploits, const FloodTable &floods, const string &outFileName, int topK, int exploitThreshold, int burstThreshold)
{
    ofstream report(outFileName);
    if (!report)
        return false;

    ThreatMaxHeap<ExploitNode *> exploitHeap;
    for (int i = 0; i < ExploitTable::TABLE_SIZE; i++)
    {
        ExploitNode *curr = exploits.buckets[i];
        while (curr != nullptr)
        {
            if (curr->threatScore >= exploitThreshold)
                exploitHeap.push(curr);
            curr = curr->next;
        }
    }

    ExploitNode **topExploiters = new ExploitNode *[topK];
    int extractedExploits = 0;
    while (!exploitHeap.isEmpty() && extractedExploits < topK)
    {
        topExploiters[extractedExploits++] = exploitHeap.extractMax();
    }

    if (extractedExploits > 1)
        quickSortChronological(topExploiters, 0, extractedExploits - 1);

    ThreatMaxHeap<FloodNode *> floodHeap;
    for (int i = 0; i < FloodTable::TABLE_SIZE; i++)
    {
        FloodNode *curr = floods.buckets[i];
        while (curr != nullptr)
        {
            if (curr->peakBurst >= burstThreshold)
                floodHeap.push(curr);
            curr = curr->next;
        }
    }

    FloodNode **topTargets = new FloodNode *[topK];
    int extractedFloods = 0;
    while (!floodHeap.isEmpty() && extractedFloods < topK)
    {
        topTargets[extractedFloods++] = floodHeap.extractMax();
    }

    if (extractedFloods > 1)
        quickSortChronological(topTargets, 0, extractedFloods - 1);

    report << "====================================================================================\n";
    report << "                     DFIR AUTOMATED THREAT TRIAGE INCIDENT REPORT                   \n";
    report << "====================================================================================\n\n";

    report << "[SECTION 1] CONFIRMED EXPLOIT ACTORS (Chronological Kill-Chain by First Seen)\n";
    report << "------------------------------------------------------------------------------------\n";
    if (extractedExploits == 0)
    {
        report << "No source IPs exceeded the exploit threat threshold (" << exploitThreshold << ").\n";
    }
    else
    {
        report << left
               << setw(22) << "First Seen"
               << setw(22) << "Last Seen"
               << setw(17) << "Source IP"
               << setw(14) << "Primary Type"
               << setw(8) << "Hits"
               << "Score\n";

        for (int i = 0; i < extractedExploits; i++)
        {
            ExploitNode *e = topExploiters[i];
            report << left
                   << setw(22) << e->firstSeen
                   << setw(22) << e->lastSeen
                   << setw(17) << e->srcIP.getIP()
                   << setw(14) << e->primaryAttack
                   << setw(8) << e->exploitCount
                   << e->threatScore << '\n';
        }
    }

    report << "\n[SECTION 2] VOLUMETRIC DoS / DDoS TARGETS (Chronological by First Seen)\n";
    report << "------------------------------------------------------------------------------------\n";
    if (extractedFloods == 0)
    {
        report << "No destination IPs exceeded the 60s burst threshold (" << burstThreshold << " reqs).\n";
    }
    else
    {
        report << left
               << setw(22) << "First Seen"
               << setw(22) << "Last Seen"
               << setw(17) << "Target IP"
               << setw(10) << "Class"
               << setw(9) << "Total"
               << setw(11) << "Peak60s"
               << setw(10) << "Sources"
               << "Score\n";

        for (int i = 0; i < extractedFloods; i++)
        {
            FloodNode *f = topTargets[i];
            string floodClass = (f->uniqueSources > 1) ? "DDOS" : "DOS";

            report << left
                   << setw(22) << f->firstSeen
                   << setw(22) << f->lastSeen
                   << setw(17) << f->dstIP.getIP()
                   << setw(10) << floodClass
                   << setw(9) << f->totalRequests
                   << setw(11) << f->peakBurst
                   << setw(10) << f->uniqueSources
                   << f->threatScore << '\n';
        }
    }

    report << "\n====================================================================================\n";

    delete[] topExploiters;
    delete[] topTargets;
    report.close();
    return true;
}