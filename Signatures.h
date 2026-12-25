#ifndef SIGNATURES_H
#define SIGNATURES_H
#include "Log_Entries.h"
#include <string>

class SignatureRule
{
public:
    std::string pattern;
    std::string attackType;
    int severityWeight;
    int badChar[256];

    SignatureRule(std::string pat = "", std::string type = "BENIGN", int weight = 0);
};

class RuleTable
{
public:
    SignatureRule *rules;
    int count;
    int capacity;

    RuleTable();

    void put(const SignatureRule &);
    const SignatureRule &get(int) const;

    ~RuleTable();
};

bool loadSignatures(std::string, RuleTable &);

bool boyerMooreSearch(const std::string &, const SignatureRule &);

void inspectPayloads(Log_List &, const RuleTable &);

#endif