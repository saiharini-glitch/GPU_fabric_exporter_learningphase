
#include <iostream>
#include <vector>
#include <iomanip>
#include "bth_parser.hpp"

using namespace std;

int main(){
    vector<uint8_t> packet={
        
        0x00,0x1A,0x2B,0x3C,0x4D,0x5E,
        0xAA,0xBB,0xCC,0xDD,0xEE,0xFF,
        0x08,0x00,

        
        0x45,0x00,
        0x00,0x28,
        0x00,0x01,
        0x00,0x00,
        0x40,0x11,
        0x00,0x00,
        192,168,1,10,
        192,168,1,20,

        
        0x30,0x39,
        0x12,0xB7,
        0x00,0x14,
        0x00,0x00,

        
        0x0A,          //OpCode
        0x00,          //Flags
        0xFF,0xFF,     //P_Key
        0x00,          //Reserved
        0x01,0x02,0x03,//Destination QP
        0x00,          //Acknowledge/reserved
        0x04,0x05,0x06 //PSN
    };

    auto result=parse_bth(packet,42,54);
    if(!result){
        cout<<"Invalid BTH header\n";
        return 1;
    }

    cout<<"OpCode: 0x"<<hex<<static_cast<int>(result->opcode)<<'\n';
    cout<<"P_Key: 0x"<<hex<<result->pkey<<'\n';
    cout<<"Destination QP: 0x"<<hex<<result->destination_qp<<'\n';
    cout<<"PSN: 0x"<<hex<<result->psn<<'\n';

    return 0;
}
