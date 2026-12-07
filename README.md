# Broken Tab

**Difficulty:** Medium
**Created Date:** 2026-12-03 
**Completed Date:** 2026-12-07 

---

## Challenge Description
> A seemingly legitimate browser extension becomes the entry point for a security incident. Following a browser crash, forensic artifacts reveal a downloaded extension, a second-stage payload, and a component that allows the extension to interact with the operating system. By correlating browser history, Sysmon logs, and network captures, investigators must reconstruct the execution chain, uncover encrypted command-and-control communications, and trace the theft of financial information.

---

## Walkthrough & Tasks

### Task 1
**Task Request:** What URL was accessed immediately before the crash ?

**Solution:**
* Step 1 : In order to see which urls were visited by the user alongside their timestamps, we could open the History file in \Chrome\Data\profile\Default\History as an sqlite database file to see its content.
* Step 2 : In the url table, we could inspect the last_visit_time column in a standard date-time format by executing the following commands :

```sqlite
SELECT 
    url,
    datetime(last_visit_time / 1000000 - 11644473600, 'unixepoch') AS visit_time_utc,
    datetime(last_visit_time / 1000000 - 11644473600, 'unixepoch', '+7 hours') AS visit_time_utc7
FROM 
    urls;
```
* Step 3 : Now that we know at which time did the victim visited a certain url, we just need to find when did the crash happened. From what I can find, sysmon logs could save browser crashing event with the id 1000-1002 but sadly I didnt find that in the given evtx files. Another info I found is that when a browser crash, crashpad would create some report dmp files at \Chrome\Data\profile\Crashpad\reports so I decide to inspect the readable strings of all 3 given dmp files to see if theres any url info inside : 

```powershell
PS D:\cyberdefender\Broken_tab\Chrome\Data\profile\Crashpad\reports> Select-String -Path .\099e48ce-0778-4b92-acb4-8754f2c18ba4.dmp -Pattern "https?://" -AllMatches

099e48ce-0778-4b92-acb4-8754f2c18ba4.dmp:69:view-count3loaded-origin-0http://cdn-research.lab.ru:8
000web-frame-count3gpu-generation-intel0        gpu-vsver5.0    gpu-psver5.0


PS D:\cyberdefender\Broken_tab\Chrome\Data\profile\Crashpad\reports> Select-String -Path .\e84a326d-6fe3-42d3-b7be-d5acd2e8bbf8.dmp -Pattern "https?://" -AllMatches
PS D:\cyberdefender\Broken_tab\Chrome\Data\profile\Crashpad\reports> Select-String -Path .\fc2d7df5-290e-49f2-bd4c-2bf267b1eb5c.dmp -Pattern "https?://" -AllMatches
```
* Step 4 : While we did find a coherent url that existed in the History file, thats the false answer so now we got to find another method to see which url was visited before the crash. Session is another viable method I found along the way since its meant as a contigency plan for browser crashing so you can restore your workflow after a browser crash. We could use the following python program to check the Session/Tab file content : 

```python
#!/usr/bin/env python3
import re
import sys
from pathlib import Path
from collections import Counter

# Match valid URL characters while stopping at null bytes, quotes, or binary control chars
ASCII_URL_RE = re.compile(rb'https?://[A-Za-z0-9\-._~:/?#\[\]@!$&\'()*+,;=%]+')

def extract_urls(file_path: Path):
    data = file_path.read_bytes()
    ordered_urls = []
    counts = Counter()


    for match in ASCII_URL_RE.finditer(data):
        url = match.group(0).decode('utf-8', errors='ignore')
        if url not in counts:
            ordered_urls.append((url, "ASCII/UTF-8", match.start()))
        counts[url] += 1

    return ordered_urls, counts

def main():

    for arg in sys.argv[1:]:
        path = Path(arg)
        print(f"\n{'='*70}")
        print(f"File: {path.name} ({path.stat().st_size:,} bytes)")
        print(f"{'='*70}")

        urls, counts = extract_urls(path)
        if not urls:
            print("No HTTP/HTTPS URLs found.")
            continue

        print(f"{'OFFSET':<10} | {'COUNT':<5} | {'ENCODING':<11} | URL")
        print("-" * 70)
        for url, enc, offset in urls:
            print(f"0x{offset:08x} | {counts[url]:<5} | {enc:<11} | {url}")

if __name__ == "__main__":
    main()
```
* By using the script on the Tabs file, we can see that the last visit site is indeed the answer of the question.

**Answer:** ` http://cdn-research.lab.ru:8000/web-exploitation.html `

---


### For task 2-9, we will be working on one file which is the 099e48ce-0778-4b92-acb4-8754f2c18ba4.dmp report file created by crashpad that was logged inside Incident-Sysmon.evtx with event id 11. This file was created right before the malicious extension start downloading itself plus the other 2 dmp files werent logged elsewhere so we will pick this as a reliable source of answer.
### Task 2
**Task Request:** Which image contains the instruction that triggered the access violation?

**Solution:**
* [Step 1...]
* [Step 2...]

```bash
# Insert commands or payloads used here
```

**Answer:** ` [Insert Flag/Answer] `

---

### Task 3
**Task Request:** What is the absolute virtual address of the instruction that performs the invalid memory access?

**Solution:**
* Step 1 : From my previous knowledge of binary exploitation, I know that a program could crash because of segmentation fault due to valid memory being overwritten, the value that caused the overwriting would be at the register RIP since this contains the most recent executed address. While the context here is different, the context of the browser crashing and theres an invalid memory accessing attempt would push me to the idea of a malicious command having its address in RIP at the current moment.

CONTEXT:  (.ecxr)
rax=00007ffd9d1bc0c0 rbx=0000000000000002 rcx=0000000090af2db0
rdx=000057940024c100 rsi=00000033b7dfca90 rdi=00000033b7dfca80
*rip=00007ffd925eb8d8* rsp=00000033b7dfc9d0 rbp=00000033b7dfcb70
 r8=00000033b7dfca90  r9=00000033b7dfca80 r10=00000fffb332bbcc
r11=0000000000001000 r12=0000579400154310 r13=00005794004b0080
r14=000001c500000000 r15=0000579400155ff0

**Answer:** `00007ffd925eb8d8`

### Task 4

**Task Request:** What virtual address was the faulting instruction attempting to dereference?

**Solution:**

* Step 1 : In the info below the address field of each registers, we see that the content of the command that was performing invalid memory access was trying to increase the value at register rax by 1 . We could also see the address of the target register so we would have that as the answer of task 4.


```
chrome!std::__Cr::__cxx_atomic_fetch_add [inlined in chrome!blink::String::operator=+0x18]:
00007ffd`925eb8d8 f0ff00          lock inc dword ptr [rax] ds:00007ffd`9d1bc0c0=00000001
Resetting default scope


```

**Answer:** `00007ffd9d1bc0c0`


### Task 5
**Task Request:** Which fully qualified Chromium function contains the faulting instruction?

**Solution:**
* Step 1 : From the content of task 4, we could see the chromium function above the faulting instruction

**Answer:** ` chrome!blink::String::operator=+0x18 `

---

### Task 6
**Task Request:** Which function directly invokes the identified Chromium function immediately before the crash? Submit the function name using the Class::Function format.
**Solution:**
* When we print out the stack with the command k won windbg, we would have the frame directly below being the caller to the frame above. We just need to find where the chromium function is and have the answer being the command under it.

```stack
00000033`b7dfc9d0 00007ffd`9995e0f0     chrome!blink::String::operator=+0x18 
0e 00000033`b7dfca00 00007ffd`9995dea1     chrome!blink::FontFeatureValuesMapIterationSource::FetchNextItem+0x30
```

**Answer:** ` FontFeatureValuesMapIterationSource::FetchNextItem `

---

### Task 7
**Task Request:** From the captured call stack, identify the V8 callback that directly invokes the native iterator operation. Submit only the callback name in Class::Function format.

**Solution:**
* Step 1 : Honestly, there is only one v8 callback command shown on the stack so imma just pick it for an easy answer.

```stack
00000033`b7dfcad0 00007ffd`92d558f4     chrome!blink::`anonymous namespace'::v8_sync_iterator_css_font_feature_values_map::NextOperationCallback+0x7b [C:\b\s\w\ir\cache\builder\src\out\ff92-win64-clang\gen\third_party\blink\renderer\bindings\core\v8\v8_sync_iterator_css_font_feature_values_map.cc @ 85] 
11 00000033`b7dfcb20 00007ffd`92d545aa     chrome!Builtins_CallApiCallbackGeneric+0xb4
12 00000033`b7dfcb80 00007ffd`92d5425c     chrome!Builtins_InterpreterEntryTrampoline+0x12a
```

**Answer:** ` v8_sync_iterator_css_font_feature_values_map::NextOperationCallback `

---

### Task 8
**Task Request:** Using the Chrome version and the affected Chromium functionality identified above, identify the CVE associated with this vulnerability.

**Solution:**
* I gotta need the help with AI overview with this because a lot of first page results didnt get accepted. You can check the chrome version in \Broken_tab\Chrome\App\Chrome-bin with its version being 144.0.7559.113 .

**Answer:** ` CVE-2026-2441 `

---

### Task 9
**Task Request:** Which memory address identifies the native iterator object involved in the crash?

**Solution:**

* Step 1 : By restoring the frame of task 7 at 0e and read its context  . We would have the answer in the this paramenter.
```
0:000> .frame 0e
0e 00000033`b7dfca00 00007ffd`9995dea1     chrome!blink::FontFeatureValuesMapIterationSource::FetchNextItem+0x30 [C:\b\s\w\ir\cache\builder\src\third_party\blink\renderer\core\css\css_font_feature_values_map.cc @ 29] 
0:000> dv /t /v
@rsi              class blink::FontFeatureValuesMapIterationSource * this = 0x00002b34`0040ec50
<unavailable>     class blink::ScriptState * script_state = <value unavailable>
<unavailable>     class blink::String * map_key = <value unavailable>
@rdi              class blink::Vector<unsigned int,0,blink::PartitionAllocator> * map_value = 0x00000033`b7dfca80 (empty)
```

**Answer:** ` 00002b340040ec50 `

---

### Task 10
**Task Request:** Following the browser crash, the victim's browser automatically downloaded a file from the attacker-controlled server. What is the name of the downloaded file?

**Solution:**
* Step 1 : In the History file earlier, the downloads table is completely empty so we gotta find another way to see download history. One thing that I found with the help of chatbot is that event id 11 is for file creation and downloading a file counts as a file creation event in sysmon log. So I just have to search the closest log to the .dmp file creation of Crashpad to find which files are downloaded.
* Step 2 : By applying the filter of event id 11 on event viewer, the sysmon log file shows zip file was downloaded right after the crash with the following info : 

```content
The following information was included with the event: 

Downloads
2026-10-23 10:04:22.187
EV_RenderedValue_2.00
2360
C:\Chrome-144\App\Chrome-bin\chrome.exe
C:\Users\karti\Downloads\Course-Downloader.zip:Zone.Identifier
2026-10-23 10:04:18.293
IAMROOT-LABS\karti

```
* Also in the later log of event id 11, this zip files also contain a lot of suspicious script so I would say thats a solid evidence right there.

**Answer:** ` Course-Downloader.zip `

---

### Task 11
**Task Request:** The attacker tricked the victim into opening the downloaded file. Which suspicious destination IP address and port were observed immediately after the download?

**Solution:**
* Step 1 : A.The timestamp of the creation of Crashpad dmp file in sysmon logs is 1 minute early to the time the first packet in the pcap file is recorded ( 10:04:xx vs 10:05:xx ) so I honestly cant build a logical sequence of what happened. One thing I can do is that I knew which Tcp stream was from the client contacting with the attacker, I can just find the earliest instant of that via scrolling through stream channel and pick the earliest one with result ( channel 2 ). *BOOM* , we have the answer like that.


**Answer:** ` 192.168.1.12:8081 `

---

### Task 12
**Task Request:** The downloaded file was a malicious browser extension. After the victim was tricked into executing the second downloaded payload, which file does the installer executes to extend the extension’s capabilities to the operating system level?

**Solution:**
* Step 1 : Ok so I found no evidences to back up my answer much beside the fact that in the downloaded files inside Course-Downloader.zip, there is only one executable and install.py already did it thing ( tcp stream channel 10 ) and there is little to no trace of the other files so I can only rely on the good ol guessing game.


**Answer:** ` util_bridge.exe `

---

### Task 13
**Task Request:** The victim begins receiving transaction notifications on their cellphone and suspects that their credit card details have been stolen. Analyze the identified malicious extension and packet capture to determine the stolen credit card details.

**Solution:**

* While I spent a lot of time on this challenge, one thing I myself can ensure is that chasing for the encryption key for this challenge is , so far, impossible since all traits are deleted.

* Step 1 :  By inspecting the websocket stream at channel 2 in the pcap file, we can see that there are encrypted data being transferred between the server and the client machine . From the request of the question , you would indeed think that the best course is to decrypt this traffic and it would take you less than 4 hours to realize any infos about which encryption method was used or what the key could be are basically gone.
To go into further details, the pcap doesnt hold any valuable file ( or any files at all ) for you to export. There arent any header bytes for zip files either so we cant reconstruct Course-Downloader.zip so I would say the pcap is practically useless now. 

* Step 2 : Using the good old brute-force-with-strings strat, any folder that the chatbot would think of like Scriptcache/ or IndexedDb/ would also not hold any info about the malicious extensions or leftover exploiting code . I did search for every instance of extensions belong to the files inside Course-Downloader.zip but most of them dont exist the the one that do ( manifest.json ) are all false positive.

* Step 3 : At this point I decide to be a caveman and just dig in the History file earlier to confirm one thing in mind " Did the victim somehow save his/her payment info on the browser, sorta like having autofill passwords , so that I could extract it " . Funnily enough, I got quite the evidence that this victim *MUST* surely have the ability to spend money since two of the sites he/she visited are an annual membership page ( https://www.offsec.com/products/annual-membership/... ) and an ebook product page ( https://www.f5.com/go/ebook/api-security-for-dummies...) . With this *HYPOTHESIS* in my mind, I decide to find which file would potentially hold the payment info in the browser. Lo and behold, "Web data" at \Broken_tab\Chrome\Data\profile\Default has the exact info we need in the autofill column, there is only one hustle left which is finding a 4 letters word to replace "number" to fit in the answer format. My chatbot suggested that "card" is an alternative to "numb" that people usually use so I tried that out.

| name   | value             | value_lower       |
|--------|-------------------|-------------------|
| name   | Tony              | tony              |
| number | 3782 822463 10006 | 3782 822463 10006 |
| expiry | 10/27             | 10/27             |


**Answer:** ` {"name":"Tony","card":"3782 822463 10006","expiry":"10/27"} `

---

## Summary / Key Takeaways
* [Briefly summarize what you learned from this box/challenge]
