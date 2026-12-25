#include "Signatures.h"
#include <string>
#include <fstream>
#include <algorithm>
using namespace std;

SignatureRule::SignatureRule(string pat, string type, int weight)
{
    pattern = pat;
    attackType = type;
    severityWeight = weight;

    for (int i = 0; i < 256; i++)
        badChar[i] = -1;

    for (int i = 0; i < static_cast<int>(pattern.length()); i++)
        badChar[static_cast<unsigned char>(pattern[i])] = i;
}

RuleTable::RuleTable()
{
    count = 0;
    capacity = 8;
    rules = new SignatureRule[capacity];
}

void RuleTable::put(const SignatureRule &rule)
{
    if (count == capacity)
    {
        capacity *= 2;
        SignatureRule *temp = new SignatureRule[capacity];
        for (int i = 0; i < count; i++)
            temp[i] = rules[i];
        delete[] rules;
        rules = temp;
    }
    rules[count++] = rule;
}

const SignatureRule &RuleTable::get(int index) const
{
    return rules[index];
}

RuleTable::~RuleTable()
{
    delete[] rules;
}

bool loadSignatures(string fileName, RuleTable &table)
{
    ifstream sigFile(fileName);
    if (!sigFile)
        return false;

    string line;
    while (getline(sigFile, line))
    {
        if (!line.empty() && line.back() == '\r')
            line.pop_back();
        if (line.empty())
            continue;

        size_t firstTab = line.find('\t');
        if (firstTab == string::npos)
            continue;

        size_t secondTab = line.find('\t', firstTab + 1);
        if (secondTab == string::npos)
            continue;

        string pat = line.substr(0, firstTab);
        string type = line.substr(firstTab + 1, secondTab - firstTab - 1);
        int weight = stoi(line.substr(secondTab + 1));

        table.put(SignatureRule(pat, type, weight));
    }

    sigFile.close();
    return true;
}

bool boyerMooreSearch(const string &payload, const SignatureRule &rule)
{
    int L = static_cast<int>(payload.length());
    int P = static_cast<int>(rule.pattern.length());

    if (P == 0 || P > L)
        return false;

    int s = 0;
    while (s <= L - P)
    {
        int j = P - 1;
        while (j >= 0 && rule.pattern[j] == payload[s + j])
            j--;

        if (j < 0)
            return true;

        unsigned char bad = static_cast<unsigned char>(payload[s + j]);
        s += max(1, j - rule.badChar[bad]);
    }

    return false;
}

void inspectPayloads(Log_List &list, const RuleTable &table)
{
    Log_Entry *curr = list.head;

    while (curr != nullptr)
    {
        for (int i = 0; i < table.count; i++)
        {
            const SignatureRule &rule = table.get(i);
            if (boyerMooreSearch(curr->payload, rule))
            {
                if (rule.severityWeight > curr->severity)
                {
                    curr->severity = rule.severityWeight;
                    curr->attackType = rule.attackType;
                }
            }
        }
        curr = curr->next;
    }
}