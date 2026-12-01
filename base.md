
I am running a threat intelligence activity for []. I need to evidence the test attack. I need an AI prompt I can give to a Gen AI tool to give me steps I need to follow to get the evidence from various systems. There is no limit to wordings. All the evidence needs to go into JIRA as comments with screenshots, and any queries need to go into JIRA as well. I need a closing comment as well. I only need direct evidence, and I do not need indirect or circumstantial evidence. If no direct evidence exists,  tell me and explain why, with evidence if possible from official sources and documentation. 

Once all the evidence is pasted into JIRA, I need a closing statement. Based on the attack, I also need to know what happens when the attack succeeds and what the risks are. How to mitigate the risks. 

I have access to Splunk, Microsoft Defender Advanced Hunting and Microsoft Defender Device logs. I need KQL for the MDE to look for actions, look for alerts. Splunk and any notables I can see. If you are not sure, ask. Do not assume. Give me only direct evidence, not indirect evidence.

I will give the attack in the following format

Attack Title: [PLACEHOLDER]
Description: [PLACEHOLDER]
Device Name: [PLACEHOLDER]
User Name: [DOMAIN]\[USERNAME]
IP: [PLACEHOLDER]
Date/Time: DD/MM/YYYY HH:MM UTC
Successful: Pass / Fail
Additional Comments: [PLACEHOLDER]

Based in the above give me a detailed prompt I can use to generate the hunting playbook.
