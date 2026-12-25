#include "Log_Entries.h"
#include <iostream>
using namespace std;

Log_Entry::Log_Entry(string ts, string sIP, string dIP, string pt, string pl)
{
    timestamp = ts;
    srcIP.setIP(sIP);
    dstIP.setIP(dIP);
    protocol = pt;
    payload = pl;
    attackType = "BENIGN";
    severity = 0;
    next = prev = nullptr;
}

Log_List::Log_List() { head = tail = nullptr; }

void Log_List::insertEntry(std::string ts = "", std::string sIP = "", std::string dIP = "", std::string pt = "", std::string pl = "")
{
    Log_Entry *l = new Log_Entry(ts, sIP, dIP, pt, pl);
    if (head == nullptr)
    {
        head = tail = l;
        return;
    }

    l->prev = tail;
    tail->next = l;
    tail = l;
}

void Log_List::deleteEntry(Log_Entry *entry)
{
    if (head == nullptr || entry == nullptr)
        return;

    if (head == tail && head == entry)
    {
        delete entry;
        head = tail = nullptr;
        return;
    }

    if (head == entry)
    {
        head = head->next;
        delete entry;
        head->prev = nullptr;
        return;
    }

    if (tail == entry)
    {
        tail = tail->prev;
        delete entry;
        tail->next = nullptr;
        return;
    }

    entry->prev->next = entry->next;
    entry->next->prev = entry->prev;
    delete entry;
}

void Log_List::traverse()
{
    if (head == nullptr)
    {
        cout << "NO LOGS!\n";
        return;
    }
    Log_Entry *curr = head;

    while (curr != nullptr)
    {
        cout << curr->timestamp << " | " << curr->srcIP.getIP() << " | " << curr->dstIP.getIP() << " | " << curr->protocol << " | " << curr->payload << " | " << curr->attackType << " | " << curr->severity << endl;
        curr = curr->next;
    }
}

Log_List::~Log_List()
{
    while (head != nullptr)
    {
        deleteEntry(head);
    }
}