# Threat Detection Lab

## Introduction
This project demonstrates how to use Azure Sentinel to monitor and visualise live cyberattacks in real time. A honeypot virtual machine is deployed in Microsoft Azure and intentionally left vulnerable to attract malicious login attempts. 

## Creating the Honeypot (VM machine)
Firstly i created a windows 10 virtual machine on Azure. Then i allowed all inbound traffic coming to the virtual machine and proceeded to log into the virtual machine and turned off the windows firewall.
 <img width="600" alt="image" src="https://i.imgur.com/KtWUMl7.png">

## Logging into the VM and inspecting the logs
Before i logged back into my VM i purposefully failed 3 logins as a different username. Then i logged into the VM with the correct username and passowrd. After i went to the event viewer and inspected the security logs. I saw the 3 failed login attemps under the eventID of 4625 whic is the ID for a failled login attempt.

## Log forwarding and KQL
 I Created Log Analytics Workspace and Created a Sentinel Instance and connected it to Log Analytics. Then Configured the “Windows Security Events via AMA” connector. After this i created the DCR within sentinel and query for logs within the LAW. At this point i was able to query the Log analytics workspace as well as the SIEM and observed all the logs with the Eventid == 4625

 <img width="600" alt="image" src="https://i.imgur.com/huBFX3Y.png">


## Log Enrichment and Finding Location Data
 I Observed the SecurityEvent logs in the Log Analytics Workspace and there was no location data, only IP address, which we can use to derive the location data. I then imported a spreadsheet (as a “Sentinel Watchlist”) which contains geographic information for each block of IP addresses. 
 Within Sentinel,  I created the watchlist:

Name/Alias: geoip
Source type: Local File
Number of lines before row: 0
Search Key: network

and Allowed the watchlist to fully import, there was a total of roughly 54,000 rows.  I Observed the logs that now have geographic information, so we can see where the attacks are coming from

let GeoIPDB_FULL = _GetWatchlist("geoip");
let WindowsEvents = SecurityEvent
    | where IpAddress == <attacker IP address>
    | where EventID == 4625
    | order by TimeGenerated desc
    | evaluate ipv4_lookup(GeoIPDB_FULL, IpAddress, network);
WindowsEvents


## Attack Map creation
Within Sentinel,  I create a new Workbook and deleted the prepopulated elements and adedd a “Query” element. Furthermore i added a map.json. Finally I Observed the query, map settings and the map

<img width="600" alt="image" src="https://i.imgur.com/7ikrIcf.png">


## Conclusion

This project demonstrates a practical application of cloud-based security monitoring and threat intelligence using Azure Sentinel. By designing a controlled honeypot environment, I was able to safely attract and capture live attack data, enrich it with geolocation information, and visualize global threat activity in real time. This approach not only showcases technical proficiency in SIEM deployment, log management, and data visualization, but also reflects the analytical mindset required for incident detection, threat analysis, and proactive security operations in modern enterprise environments.
