#ifndef IP_ADDR_H
#define IP_ADDR_H

#include <string>

class IP_Addr
{
public:
    int oct1;
    int oct2;
    int oct3;
    int oct4;

    IP_Addr();
    IP_Addr(std::string);

    void setIP(std::string);
    std::string getIP() const;

    bool operator==(const IP_Addr &) const;
    bool operator>(const IP_Addr &) const;
    bool operator<(const IP_Addr &) const;
};

#endif