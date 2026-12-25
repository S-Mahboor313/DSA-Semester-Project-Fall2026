#include "IP_Addr.h"
using namespace std;

IP_Addr::IP_Addr()
{
    oct1 = oct2 = oct3 = oct4 = 0;
}

IP_Addr::IP_Addr(string addr)
{
    setIP(addr);
}

void IP_Addr::setIP(std::string addr)
{
    size_t d1 = addr.find('.');
    if (d1 == string::npos)
        return;

    size_t d2 = addr.find('.', d1 + 1);
    if (d2 == string::npos)
        return;

    size_t d3 = addr.find('.', d2 + 1);
    if (d3 == string::npos)
        return;

    oct1 = stoi(addr.substr(0, d1));
    oct2 = stoi(addr.substr(d1 + 1, d2 - d1 - 1));
    oct3 = stoi(addr.substr(d2 + 1, d3 - d2 - 1));
    oct4 = stoi(addr.substr(d3 + 1));
}

string IP_Addr::getIP() const
{
    string addr = to_string(oct1) + '.' + to_string(oct2) + '.' + to_string(oct3) + '.' + to_string(oct4);
    return addr;
}

bool IP_Addr::operator==(const IP_Addr &other) const
{
    if (this->getIP() == other.getIP())
        return true;
    return false;
}

bool IP_Addr::operator>(const IP_Addr &other) const
{
    if (oct1 > other.oct1)
        return true;
    if (oct1 == other.oct1)
    {
        if (oct2 > other.oct2)
            return true;
        if (oct2 == other.oct2)
        {
            if (oct3 > other.oct3)
                return true;
            if (oct3 == other.oct3)
            {
                if (oct4 > other.oct4)
                    return true;
            }
        }
    }
    return false;
}

bool IP_Addr::operator<(const IP_Addr &other) const
{
    if (oct1 < other.oct1)
        return true;
    if (oct1 == other.oct1)
    {
        if (oct2 < other.oct2)
            return true;
        if (oct2 == other.oct2)
        {
            if (oct3 < other.oct3)
                return true;
            if (oct3 == other.oct3)
            {
                if (oct4 < other.oct4)
                    return true;
            }
        }
    }
    return false;
}