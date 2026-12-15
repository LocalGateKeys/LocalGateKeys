"""Print the owner and DACL of a scratch agent's named pipe (identity boundary check)."""
import json
import os
import sys

import win32con
import win32file
import win32security as w

pipe = json.load(open(os.path.join(sys.argv[1], "agent-state.json")))["pipe"]
handle = win32file.CreateFile(pipe, win32con.READ_CONTROL, 0, None, win32file.OPEN_EXISTING, 0, None)
sd = w.GetSecurityInfo(handle, w.SE_KERNEL_OBJECT, w.DACL_SECURITY_INFORMATION | w.OWNER_SECURITY_INFORMATION)
owner = sd.GetSecurityDescriptorOwner()
dacl = sd.GetSecurityDescriptorDacl()


def name(sid):
    try:
        acct, dom, _ = w.LookupAccountSid(None, sid)
        return dom + "\\" + acct
    except Exception:
        return w.ConvertSidToStringSid(sid)


print("owner", name(owner))
print("ace_count", dacl.GetAceCount())
for i in range(dacl.GetAceCount()):
    ace = dacl.GetAce(i)
    print("ace", name(ace[2]), "mask=0x%08x" % ace[1])
win32file.CloseHandle(handle)
