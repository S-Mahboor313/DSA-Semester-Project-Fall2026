#ifndef ALLOWED_IP_H
#define ALLOWED_IP_H
#include "IP_Addr.h"
#include "Log_Entries.h"

class IP_Node
{
public:
    IP_Addr IP;
    int height;
    IP_Node *left;
    IP_Node *right;

    IP_Node(std::string);
};

int height(IP_Node *);

int getBalance(IP_Node *);

void updateHeight(IP_Node *);

IP_Node *rightRotate(IP_Node *);

IP_Node *leftRotate(IP_Node *);

IP_Node *insert(IP_Node *, IP_Addr);

IP_Node *minValueNode(IP_Node *);

bool searchIP(IP_Node *, IP_Addr);

void free_IP_Tree(IP_Node *);

bool populate_IP_Tree(std::string, IP_Node *&);

void removeAllowed(Log_List &, IP_Node *);

#endif