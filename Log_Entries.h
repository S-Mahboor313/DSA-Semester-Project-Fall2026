#ifndef LOG_ENTRIES_H
#define LOG_ENTRIES_H

#include "IP_Addr.h"

class Log_Entry
{
public:
    std::string timestamp;
    IP_Addr srcIP;
    IP_Addr dstIP;
    std::string protocol;
    std::string payload;
    std::string attackType;
    int severity;
    Log_Entry *next;
    Log_Entry *prev;

    Log_Entry(std::string, std::string, std::string, std::string, std::string);
};

class Log_List
{
public:
    Log_Entry *head;
    Log_Entry *tail;

    Log_List();

    void insertEntry(std::string, std::string, std::string, std::string, std::string);

    void deleteEntry(Log_Entry *);

    void traverse();

    ~Log_List();
};

#endif