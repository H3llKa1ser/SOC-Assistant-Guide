# Help Desk Impersonation

### 1) Check Teams messages to the victim

    MessageEvents_CL
    | where IsExternalThread == true
    | where RecipientDetails has "j.smith@domain.com"
    | project Timestamp, SenderDisplayName, SenderEmailAddress, RecipientDetails
    | sort by Timestamp asc

### 2) Check if target sender address contacted anyone else

    MessageEvents_CL
    | where SenderEmailAddress == "<sender address from your last result>"
    | project Timestamp, RecipientDetails
    | sort by Timestamp asc

### 3) According to use case, pivot to victim device

    DeviceProcessEvents_CL
    | where AccountUpn == "j.smith@domain.com"
    | where FileName =~ "QuickAssist.exe"
    | project Timestamp, DeviceName, FileName
    | sort by Timestamp asc
