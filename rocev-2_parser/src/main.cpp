#include<iostream>
#include"packet_utils.hpp"
using namespace std;
int main(){
    uint8_t packet[]={0x08,0x00,0x12,0x34,0x00,0x01,0x02};
    size_t len=sizeof(packet);
    auto ethertype=read_be16(packet,len,0);
    auto value24=read_be24(packet,len,4);
    if(!ethertype||!value24){ cout<<"Invalid packet data"; return 1;}
    cout<<hex;
    cout<<"EtherType:0x"<<*ethertype<<"\n";
    cout<<"24-bit:0x"<<*value24<<"\n"; 
}