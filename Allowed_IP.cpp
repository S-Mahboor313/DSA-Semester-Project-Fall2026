#include "Allowed_IP.h"
#include <fstream>
using namespace std;

IP_Node::IP_Node(string ip)
{
    IP.setIP(ip);
    height = 1;
    left = right = nullptr;
}

int height(IP_Node *n)
{
    return n ? n->height : 0;
}

int getBalance(IP_Node *n)
{
    return n ? height(n->left) - height(n->right) : 0;
}

void updateHeight(IP_Node *n)
{
    n->height = 1 + max(height(n->left), height(n->right));
}

IP_Node *rightRotate(IP_Node *y)
{
    IP_Node *x = y->left;
    IP_Node *T2 = x->right;

    x->right = y;
    y->left = T2;

    updateHeight(y);
    updateHeight(x);

    return x;
}

IP_Node *leftRotate(IP_Node *x)
{
    IP_Node *y = x->right;
    IP_Node *T2 = y->left;

    y->left = x;
    x->right = T2;

    updateHeight(x);
    updateHeight(y);

    return y;
}

IP_Node *insert(IP_Node *node, IP_Addr ip)
{
    if (node == nullptr)
        return new IP_Node(ip.getIP());

    if (ip < node->IP)
        node->left = insert(node->left, ip);

    else if (ip > node->IP)
        node->right = insert(node->right, ip);

    else
        return node;

    updateHeight(node);

    int balance = getBalance(node);

    // Left Left Case
    if (balance > 1 && ip < node->left->IP)
        return rightRotate(node);

    // Right Right Case
    if (balance < -1 && ip > node->right->IP)
        return leftRotate(node);

    // Left Right Case
    if (balance > 1 && ip > node->left->IP)
    {
        node->left = leftRotate(node->left);
        return rightRotate(node);
    }

    // Right Left Case
    if (balance < -1 && ip < node->right->IP)
    {
        node->right = rightRotate(node->right);
        return leftRotate(node);
    }

    return node;
}

IP_Node *minValueNode(IP_Node *node)
{
    while (node->left != nullptr)
        node = node->left;
    return node;
}

bool searchIP(IP_Node *root, IP_Addr ip)
{
    if (root == nullptr)
        return false;

    else if (root->IP == ip)
        return true;

    else if (root->IP > ip)
    {
        bool val = searchIP(root->left, ip);
        return val;
    }

    else
    {
        bool val = searchIP(root->right, ip);
        return val;
    }
}

void free_IP_Tree(IP_Node *root)
{
    if (!root)
        return;
    free_IP_Tree(root->left);
    free_IP_Tree(root->right);
    delete root;
}

bool populate_IP_Tree(string fileName, IP_Node *&root)
{
    ifstream allowedList(fileName);

    if (!allowedList)
        return false;

    string thisLine;

    while (getline(allowedList, thisLine))
    {
        if (!thisLine.empty() && thisLine.back() == '\r')
            thisLine.pop_back();
        if (thisLine.empty())
            continue;
        IP_Addr ip(thisLine);
        if (!searchIP(root, ip))
            root = insert(root, ip);
    }

    allowedList.close();

    return true;
}

void removeAllowed(Log_List &l, IP_Node *root)
{
    Log_Entry *curr = l.head;

    while (curr != nullptr)
    {
        Log_Entry *nextNode = curr->next;
        if (searchIP(root, curr->srcIP))
            l.deleteEntry(curr);
        curr = nextNode;
    }
}