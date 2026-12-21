#include<iostream>
#include"pcap_reader.hpp"
#include<fstream>
#include<vector>
#include<exception>
using namespace std;
int main(int argc,char* argv[]){
    if(argc!=2){
        cerr<<"Usage: bth_parser <path_to_pcap>\n";
        return 1;
    }

    ifstream file(argv[1],ios::binary);
    if(!file.is_open()){
        cerr<<"could not open pcap file\n";
        return 1;
    }

    Pcapinfo info{};
    if(!read_pcap_header(file,info)){
        return 1;
    }

    cout<<"Pcap file opened\n";

    cout<<"Byte order:"<<(info.little_endian?"Little Endian\n":"Big Endian\n");
    cout<<"Snaplen:"<<info.snaplen<<"\n";
    
    size_t total_frames=0;
    vector<uint8_t> packet;

    try{
        while(read_packet(file,info,packet)){
            total_frames++;
            cout<<"Frame "<<total_frames<<":"<<packet.size()<<" bytes\n";

        }
    }

    catch(const exception& e){
        cerr<<"PCAP reading error"<<e.what()<<"\n";
        return 1;
    }

    cout<<"\nTotal frames read:"<<total_frames<<"\n";
    return 0;
}