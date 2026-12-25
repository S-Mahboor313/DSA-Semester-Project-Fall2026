#ifndef TRIAGE_REPORT_H
#define TRIAGE_REPORT_H

#include "ThreatTables.h"
#include <string>

template <typename NodePtr>
class ThreatMaxHeap
{
private:
    NodePtr *data;
    int size;
    int capacity;

    void siftUp(int idx)
    {
        while (idx > 0)
        {
            int parent = (idx - 1) / 2;
            if (data[idx]->threatScore > data[parent]->threatScore)
            {
                NodePtr temp = data[idx];
                data[idx] = data[parent];
                data[parent] = temp;
                idx = parent;
            }
            else
            {
                break;
            }
        }
    }

    void siftDown(int idx)
    {
        while (true)
        {
            int largest = idx;
            int left = 2 * idx + 1;
            int right = 2 * idx + 2;

            if (left < size && data[left]->threatScore > data[largest]->threatScore)
                largest = left;
            if (right < size && data[right]->threatScore > data[largest]->threatScore)
                largest = right;

            if (largest != idx)
            {
                NodePtr temp = data[idx];
                data[idx] = data[largest];
                data[largest] = temp;
                idx = largest;
            }
            else
            {
                break;
            }
        }
    }

public:
    ThreatMaxHeap()
    {
        size = 0;
        capacity = 16;
        data = new NodePtr[capacity];
    }

    bool isEmpty() const
    {
        return size == 0;
    }

    void push(NodePtr node)
    {
        if (size == capacity)
        {
            capacity *= 2;
            NodePtr *temp = new NodePtr[capacity];
            for (int i = 0; i < size; i++)
                temp[i] = data[i];
            delete[] data;
            data = temp;
        }
        data[size] = node;
        siftUp(size);
        size++;
    }

    NodePtr extractMax()
    {
        if (size == 0)
            return nullptr;

        NodePtr top = data[0];
        size--;
        if (size > 0)
        {
            data[0] = data[size];
            siftDown(0);
        }
        return top;
    }

    ~ThreatMaxHeap()
    {
        delete[] data;
    }
};

bool generateIncidentReport(const ExploitTable &exploits, const FloodTable &floods, const std::string &outFileName, int topK = 10, int exploitThreshold = 5, int burstThreshold = 5);

#endif