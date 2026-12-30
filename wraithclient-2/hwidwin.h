#include <windows.h>
#include <string>
#include <iostream>
#include <sstream>
#include <fstream>
#include "xorstr.hpp"

using namespace std;

inline string ToBase36(unsigned int value)
{
    const char* chars = xorstr_("0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ");
    string result;
    do {
        result = chars[value % 36] + result;
        value /= 36;
    } while (value > 0);
    return result;
}

inline string GetHWID()
{
    UCHAR szFileSys[255], szVolNameBuff[255];
    DWORD dwSerial, dwMFL, dwSysFlags;

    if (!GetVolumeInformationA(xorstr_("C:\\"), (LPSTR)szVolNameBuff, 255, &dwSerial, &dwMFL, &dwSysFlags, (LPSTR)szFileSys, 255))
    {
        return xorstr_("ERROR_NO_ADMIN");
    }

     
    string hwid = ToBase36(dwSerial);

     
    for (auto& c : hwid)
    {
        if (c >= '0' && c <= '9')
            c = 'A' + (c - '0');  
        else
            c = ((c - 'A' + 13) % 26) + 'A';  
    }

    return hwid;
}
