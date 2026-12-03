# Email Bombing

Hunt email bombing attempts with KQL

### 1) Reading EmailEvents

    EmailEvents_CL
    | take 5

### 2) Start with a fixed threshold

    EmailEvents_CL
    | where EmailDirection == "Inbound"
    | summarize Emails = count() by RecipientEmailAddress, Hour = bin(Timestamp, 1h)
    | where Emails > 50
    | sort by Emails desc

### 3) Compare anomaly vs baseline

    EmailEvents_CL
    | where EmailDirection == "Inbound"
    | summarize Emails = count() by RecipientEmailAddress, Hour = bin(Timestamp, 1h)
    | summarize PeakEmails = max(Emails), AvgPerHour = avg(Emails) by RecipientEmailAddress
    | extend Ratio = PeakEmails / AvgPerHour
    | sort by Ratio desc

### 4) Inspect the Burst

    EmailEvents_CL
    | where RecipientEmailAddress == "<mailbox from your last result>"
    | summarize Emails = count(), SenderDomains = dcount(SenderFromDomain) by Hour = bin(Timestamp, 1h)
    | sort by Emails desc
