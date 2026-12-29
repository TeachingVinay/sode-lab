# SODE lab

The lab for SC4018 Security Operations and Detection Engineering. It puts a small security monitoring system on your own laptop:

- **Elasticsearch and Kibana** (the Elastic Stack), where the recorded events are stored and searched;
- **recorded datasets**: event logs of Windows machines and network logs, recorded during public attack exercises;
- **tools** that fetch and load a dataset and test a detection rule against it.

Everything runs on your laptop and stays there. You work with recordings only: nothing in this lab attacks a machine, and no malicious program is downloaded or run.

## What you need

| | Minimum | Comfortable |
|---|---|---|
| Memory | 8 GB | 16 GB |
| Processors | 2 | 4 or more |
| Free disk space | 15 GB | 20 GB |
| Windows | Windows 10 version 22H2, or Windows 11 version 23H2 or later | |
| Mac | macOS 15 or later, Apple silicon or Intel | |

You also need the right to install programs on the laptop, and an internet connection for the setup (about 2 GB are downloaded once).

With 8 GB the lab works, but close other programs while you use it.

If your laptop cannot meet the minimum, see [If your laptop cannot run the lab](#if-your-laptop-cannot-run-the-lab).

Step 3 below checks all of this for you.

## Setup

You do this once. Allow about an hour; most of it is waiting for downloads.

Type each command into a terminal and press Enter. On Windows the terminal is **PowerShell** (press the Windows key, type `powershell`, press Enter). Open it the normal way, not with "Run as administrator"; Step 4 says when an administrator window is needed. On a Mac the terminal is **Terminal** (in Applications, Utilities).

After each step, compare what you see with "You should see". If it differs, stop and look at [If something goes wrong](#if-something-goes-wrong).

**SC4018, Week 1:** do Steps 1 to 6 before your Week 1 tutorial. You may also do Steps 7 to 9. The tutorial does Steps 7 to 11 with you.

### Step 1. Install Git

Git is the program that downloads this lab kit and keeps it up to date.

Windows:

```powershell
winget install -e --id Git.Git
```

Mac (a window opens; choose Install):

```bash
xcode-select --install
```

Then **close the terminal and open a new one**, and check:

```
git --version
```

You should see a line that starts with `git version`.

### Step 2. Download the lab kit

```
git clone https://github.com/TeachingVinay/sode-lab.git
```

```
cd sode-lab
```

Every later command is typed in this folder. When you open a new terminal, go back into it first with `cd sode-lab`.

### Step 3. Check your laptop

The check only reads facts about your laptop. It changes nothing. You can open the file in a text editor and read it first: that is a good habit for any script you are asked to run.

Windows:

```powershell
powershell -ExecutionPolicy Bypass -File check\check-laptop.ps1
```

Mac:

```bash
bash check/check-laptop.sh
```

You should see a list of lines marked `OK`, and two or three marked `TODO`: Docker is not installed yet, and the settings file does not exist yet. Both come in the next steps.

- A line marked `FAIL` must be solved before you go on. The line says how. If the line is about virtualisation, see [If the check says virtualisation is switched off](#if-the-check-says-virtualisation-is-switched-off).
- A line marked `WARN` is worth reading, but you can go on.

### Step 4. Install Docker Desktop

Docker runs the lab's programs in sealed boxes called containers, so that nothing has to be installed into your system. Docker Desktop is free for students.

Windows:

```powershell
winget install -e --id Docker.DockerDesktop
```

Mac: download Docker Desktop from https://www.docker.com/products/docker-desktop/ (choose "Apple silicon" or "Intel chip" to match your Mac), open the downloaded file and drag Docker to Applications.

On Windows this downloads about 600 MB, and a window asks for permission to install: allow it.

Then:

1. Start **Docker Desktop**. Accept the service agreement. You do not need to sign in or create an account: choose "Continue without signing in" or "Skip".
2. **Windows only.** If Docker Desktop says "Virtual Machine Platform is not enabled" or "WSL not installed", Windows lacks two parts that Docker needs. Do this once:
   - Press the Windows key, type `powershell`, and choose **Run as administrator**.
   - Type the two commands below, one after the other.
   - Restart Windows, then start Docker Desktop again.
   - Close the administrator window. Every other command in this guide is typed in a normal terminal.
3. Wait until Docker Desktop says **Engine running** (bottom left of its window).
4. Open a **new** terminal, go into the folder (`cd sode-lab`) and run the check of Step 3 again.

The two commands for point 2 (Windows, administrator window):

```powershell
wsl --install
```

```powershell
Enable-WindowsOptionalFeature -Online -FeatureName VirtualMachinePlatform
```

You should see Docker lines marked `OK` now, and only the settings file still marked `TODO`.

### Step 5. Create the settings file

Windows:

```powershell
Copy-Item .env.example .env
```

Mac:

```bash
cp .env.example .env
```

The file `.env` holds the lab's passwords and memory settings. The passwords are for this local lab only. Do not change the memory settings: they are the same for everyone, so that every laptop gives the same answers.

### Step 6. Start the lab

```
docker compose up -d
```

The first time, Docker downloads Elasticsearch and Kibana (about 1.5 GB). This is the long wait: from a few minutes to half an hour, depending on your connection.

When the command has finished, the lab is still starting. Check its state with a second command:

```
docker compose ps
```

You should see two lines, `sode-elasticsearch` and `sode-kibana`, and both must say `(healthy)`. Kibana needs one to two minutes after the start; until then its line says `(health: starting)`. Type `docker compose ps` again every half minute until both lines say `(healthy)`.

Typing `docker compose up -d` again does no harm, but it does not tell you whether Kibana is ready: it only says `Running`.

Now run the check of Step 3 once more. Your laptop is ready for the next steps when the last line of the check says `Result: READY` or `Result: READY, with N warning(s)`, **and** `docker compose ps` shows both lines as `(healthy)`. The check alone is not enough: it can say READY before this step is done.

### Step 7. Build the lab tools

```
docker compose build tools
```

This builds a small container with Python and the Sigma rule tools. It also downloads the list of attack techniques that the rule checker uses. In all it downloads about 100 MB. It takes from under a minute to a few minutes, depending on your connection, and ends without an error message.

If your connection was poor during this step, check afterwards that the lists are complete: see "check the lists of the rule checker" in [Every time you use the lab](#every-time-you-use-the-lab).

### Step 8. Prepare Elasticsearch and Kibana

Do this **before** you load any data.

```
docker compose run --rm tools python tools/sode_setup.py --apply
```

You should see, among the lines:

- `template logs@custom installed`
- `data view "SODE logs" (logs-*-sode) created`
- on the line "Kibana usage reports": `off` (Kibana would otherwise report usage figures to Elastic; the lab turns that off)
- on the line "Elasticsearch memory": `working memory (heap) 1,024 MB, container limit 2,048 MB`
- on the line "Elasticsearch queries": `2 processors in use; a query may hold up to 16,384 conditions`

### Step 9. Load the first recordings

```
docker compose run --rm tools python tools/sode_load.py lsass-comsvcs apt29-day1
```

This downloads the recordings (about 14 MB), checks each file against a recorded fingerprint, and loads three datasets. The large one takes several minutes.

The tool prints many lines, with many more numbers than the three below. Look only for the line "loaded" at the end of each dataset. You should see these three, and no line that says `STOPPED`:

- `184 of 184` (dataset `lsass-comsvcs`)
- `196081 of 196081` (dataset `apt29-day1-host`)
- `2140 of 2140` (dataset `apt29-day1-net`)

The last line is `sode-load: 3 dataset(s) loaded: lsass-comsvcs, apt29-day1-host, apt29-day1-net`.

### Step 10. Look at the data in Kibana

1. Open http://localhost:5601 in your browser.
2. Log in with the user name `elastic` and the password `sode-lab-elastic`.
3. Kibana opens on a page titled "Welcome home". You do not need to choose anything on it.
4. Open the menu (the three lines at the top left) and choose **Discover**.
5. The data view at the top left must say **SODE logs**.
6. Click the time range at the top right (it says "Last 15 minutes") and choose **Last 1 year**. Kibana then shows it as "Last 1 year (rounded)". Before you do this, Discover looks at the last 15 minutes only: right after loading it shows documents (the last minutes of the recordings), and from about ten minutes after loading it shows "No results". Both are expected.
7. Type this query into the search bar and press Enter:

```
process.name : "PSEXESVC.exe" and event.code : "1"
```

You should see the tab above the table read **Documents (4)**. Each of the four rows names `host.name NASHUA.dmevals.local`.

A recording is loaded as if it had ended five minutes before you loaded it. With "Last 1 year" the recordings stay in view for the whole semester. The date at the left of each row is your own load day; the time of the event itself is in the field `labels.sode_original_time`.

### Step 11. Test a detection rule

```
docker compose run --rm tools python tools/sode_validate.py rules/proc_creation_win_rundll32_process_dump_via_comsvcs.yml --dataset lsass-comsvcs
```

You should see a line "matches" with `2`, and the last line "result" with `RULE FIRED`.

Your lab is ready.

## From Week 5: the public rule collection

You do not need this for the setup. From Week 5 the lab also uses the public Sigma rule collection (SigmaHQ). Everyone works with one fixed version of it, so that a count means the same on every laptop. Fetch it once, in a terminal in the `sode-lab` folder:

```
git clone --filter=blob:none --no-checkout https://github.com/SigmaHQ/sigma.git sigma
```

```
git -C sigma sparse-checkout set rules
```

```
git -C sigma checkout 76e3698604b4a183c12c8f358bd106b099cc4fda
```

This creates a folder `sigma` of about 40 MB. Then check it:

```
docker compose run --rm tools python tools/sode_rules.py
```

You should see 2426 rule files for Windows, and the last line "result" with `OK`. A public rule is then tested like any other rule, for example:

```
docker compose run --rm tools python tools/sode_validate.py sigma/rules/windows/process_creation/proc_creation_win_sysinternals_psexesvc.yml --dataset apt29-day1-host
```

## Every time you use the lab

| To | Command |
|---|---|
| see whether the lab is running | `docker compose ps` |
| open Kibana | in your browser: `http://localhost:5601`, user name `elastic`, password `sode-lab-elastic`; then the menu, **Discover**, data view **SODE logs**, time range **Last 1 year** |
| see how much memory the lab uses | `docker stats --no-stream sode-elasticsearch sode-kibana` |
| start the lab | `docker compose up -d` |
| stop the lab (your data stays) | `docker compose stop` |
| see which datasets exist | `docker compose run --rm tools python tools/sode_load.py` |
| see the lab's settings and data | `docker compose run --rm tools python tools/sode_setup.py` |
| check the public rule collection (from Week 5) | `docker compose run --rm tools python tools/sode_rules.py` |
| check the lists of the rule checker | `docker compose run --rm tools python tools/tag_data.py` |
| get the newest version of this kit | `git pull` |

- The lab starts again by itself when Docker Desktop starts, unless you stopped it with `docker compose stop`. It is healthy one to two minutes later.
- After a restart of the laptop, Docker Desktop may not start by itself. Start it first.
- The lab uses about 2.5 GB of memory while it runs. On a laptop with 8 GB, stop it when you are not using it.
- Start Docker Desktop first if a command says it cannot connect to Docker.

## If your laptop cannot run the lab

GitHub Codespaces gives you a computer on the internet that has Git and Docker on it already. You use it through your browser, and the lab runs in it as it does on a laptop. Use it only if your own laptop cannot run the lab: it needs an internet connection all the time, and free use is limited.

A personal GitHub account includes 120 "core hours" of Codespaces a month free of charge. The lab runs on the smallest machine (2 processors, 8 GB of memory), which uses 2 core hours for every hour it runs: that is 60 hours a month. GitHub sets these amounts and may change them.

### Setup in a codespace

1. Sign in to GitHub. If you have no account, create a free one first.
2. Open https://github.com/TeachingVinay/sode-lab in your browser. Choose the green button **Code**, then the tab **Codespaces**, then **Create codespace on main**.
3. Wait until a terminal appears in the lower part of the page. It is in the lab folder already, and Git and Docker are installed. So Steps 1, 2 and 4 of the Setup above are done.
4. Do Step 3 (the laptop check), then Steps 5 to 9, as they are written above. Where a step gives a Windows command and a Mac command, use the Mac command. The laptop check marks Processor and Memory with `WARN` in a codespace; that is expected.
5. In Step 10 only the first point is different, because a codespace has no `localhost` address for your browser. Open the tab **Ports**, which is next to the tab of the terminal. Port 5601 is listed there. Choose the globe icon in its line ("Open in Browser"). Kibana opens in a new browser tab. Then go on with the second point of Step 10: log in.
6. Do Step 11 as it is written above.

In a test this took about 20 minutes.

### Every time you use the codespace

- A codespace stops by itself after 30 minutes without activity. To stop it yourself, open https://github.com/codespaces, choose the three dots beside the codespace, then **Stop codespace**. A stopped codespace uses no core hours.
- To use it again, open https://github.com/codespaces, choose the three dots beside the codespace, then **Open in browser**. If the page still says that the codespace is stopping, wait a minute and reload the page.
- In a codespace the lab does **not** start again by itself. After you have opened the codespace, start it:

```
docker compose up -d
```

Then repeat `docker compose ps` until both lines say `(healthy)`, about two minutes. The data you loaded is still there.

- A codespace that is not used for 30 days is deleted, together with the data loaded into it. Then do the setup in a new codespace.
- Keep one codespace only. Each one also uses part of a free storage allowance for as long as it exists.

## If something goes wrong

Run the laptop check of Step 3 first. It finds the common causes.

| What you see | What to do |
|---|---|
| `docker` or `git` "is not recognized" or "command not found" | Close the terminal and open a new one. If it stays, the program is not installed: go back to Step 1 or Step 4. |
| "error during connect", "Cannot connect to the Docker daemon" or "failed to connect to the docker API" | Docker Desktop is not running. Start it and wait for "Engine running". |
| The laptop check says "Virtualisation: appears to be switched off" | See [If the check says virtualisation is switched off](#if-the-check-says-virtualisation-is-switched-off). |
| Docker Desktop says "Virtual Machine Platform is not enabled" or "WSL not installed" | Windows lacks two parts that Docker needs. Do point 2 of Step 4. |
| Step 7 stops with `toomanyrequests` | Your network shares one address with many users, and that address has used up its downloads from Docker Hub for now. Try again an hour later, or use another network (for example a phone hotspot), or sign in to Docker Desktop with a free account. |
| A command waits at `Container sode-elasticsearch Waiting` | Nothing is wrong: the command waits until Elasticsearch is healthy. Close other programs. On a laptop with 8 GB this can take up to ten minutes at the first start. |
| "no configuration file provided" | You are not in the lab folder. Type `cd sode-lab` first. |
| A warning that a variable such as `ELASTIC_PASSWORD` is not set | The file `.env` is missing. Do Step 5. |
| `sode-kibana` does not become healthy | Wait three minutes. Then run `docker compose logs --tail 30 kibana` and send the output to your instructor. |
| `sode-elasticsearch` stops right after the start | Run the laptop check. Docker must have at least 2 processors and 3.5 GB of memory (Docker Desktop, Settings, Resources). |
| The browser says "Kibana server is not ready yet" | Kibana is still starting. Wait a minute and reload the page. |
| Discover says "No results match your search criteria" | Widen the time range (Step 10, point 6), and check that the data view is "SODE logs". |
| The setup tool says "the data view was NOT created" | Kibana was not ready. Wait until `docker compose ps` shows it healthy, then run Step 8 again. |
| A tool says "Elasticsearch is short of memory" | Wait a minute and run the command again. Close other programs. |
| A tool says a search is "too heavy for the lab", or reports a rule as STOPPED | That one rule needs more memory than the lab has for that dataset. Elasticsearch has restarted itself and your data is still there. Go on with the next rule, and note which rule it was. |
| A port is "in use by another program" | Another program on your laptop uses port 9200 or 5601. Close it, or tell your instructor. |
| The laptop is very slow while the lab runs | Close other programs, above all browser tabs. Stop the lab when you do not use it. |

When you ask for help, send the full output of the laptop check and of the command that failed. A photo of the screen is harder to read than copied text.

### If the check says virtualisation is switched off

Docker needs a function of the processor called virtualisation. On some Windows laptops, often business models, it is switched off in the firmware settings of the laptop (also called BIOS or UEFI). Windows cannot switch it on for you. You do it once, during a restart. Allow ten to fifteen minutes. A Mac has no such setting.

1. Confirm it. In PowerShell, type the command below. If the line it prints ends in `No`, go on.

   ```powershell
   systeminfo | findstr /C:"Virtualization Enabled In Firmware"
   ```

2. If your disk is encrypted with BitLocker, find your recovery key first: on some laptops Windows asks for it once after a change in the firmware settings. To see whether BitLocker is on, press the Windows key and type `BitLocker`. Your key is listed in your Microsoft account, under your devices.
3. Open **Settings**, then **System**, then **Recovery**. Beside **Advanced startup**, choose **Restart now**.
4. On the blue screen choose **Troubleshoot**, then **Advanced options**, then **UEFI Firmware Settings**, then **Restart**.
5. Find the virtualisation setting and switch it on. Its name and place depend on the maker of the laptop. On a Lenovo ThinkPad it is under **Security**, **Virtualization**, "Intel Virtualization Technology". Other names are "Intel VT-x", "Virtualization Technology" and, on AMD processors, "SVM Mode"; the setting is often under Security, Advanced or CPU Configuration.
6. Save and leave the settings (often the key **F10**). Windows starts.
7. Run the check of Step 3 again. The virtualisation line now says `OK`.

If you cannot find the setting, send your instructor the make and model of the laptop together with the output of the check.

### Starting again from nothing

This removes the lab's containers and **all loaded data**. The downloaded dataset files in the folder `datasets` stay.

```
docker compose down -v
```

Then do Steps 6, 8 and 9 again.

## What is in this folder

| Folder or file | What it is |
|---|---|
| `docker-compose.yml`, `.env.example` | the description of the lab's containers and its settings |
| `check/` | the laptop check |
| `tools/` | the lab tools: `sode_setup.py` (prepare), `sode_load.py` (fetch and load a dataset), `sode_validate.py` (test a rule), `sode_checklist.py` (run a list of checks), `sode_rules.py` (check the public rule collection), `tag_data.py` (the lists of the rule checker), and the two that loading builds on, `sode_fetch.py` and `sode_replay.py` |
| `rules/` | detection rules used in the first weeks |
| `baseline/` | how the lab's own recording of an ordinary Windows machine was made (it has its own README) |
| `datasets/` | appears when you load a dataset: the downloaded files |
| `sigma/` | appears when you fetch the public rule collection (from Week 5) |

Each tool explains itself at the top of its file, and prints a short help with `--help`, for example:

```
docker compose run --rm tools python tools/sode_validate.py --help
```

## Where the data comes from

The recordings are public datasets of the [OTRF Security Datasets](https://github.com/OTRF/Security-Datasets) project (MIT licence), fetched at one fixed version so that everyone has identical data. One dataset, `workstation-baseline`, is the lab's own recording of an ordinary Windows 11 machine on which nothing was attacked; the folder `baseline/` shows how it was made. Detection rules in `rules/` that come from the [SigmaHQ](https://github.com/SigmaHQ/sigma) rule collection are unchanged: each names its authors, and they stay under SigmaHQ's licence, the [Detection Rule License 1.1](https://github.com/SigmaHQ/sigma/blob/master/LICENSE.Detection.Rules.md).
