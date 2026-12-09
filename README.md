# # ESMAP

An educational command-line wrapper around Nmap, built with \`python-nmap\` and \`rich\`.

\> \*\*Safety first:\*\* this version only accepts \`localhost\` or a loopback IP address. External targets are rejected.

\## Features

\- Interactive prompts for the target and scan options

\- Standard scan by default (\`-sV -T3 --top-ports 1000\`)

\- Support for common scan, timing, and port options

\- Rejects unsupported options

\- Optional reports saved as TXT or JSON in the \`reports/\` directory

\## Requirements

\- Python 3.8 or newer

\- \[Nmap\](https://nmap.org/) installed on your system

Install Nmap using your package manager:

\`\`\`bash

\# Arch Linux

sudo pacman -S nmap

\# Debian / Ubuntu

sudo apt install nmap

\`\`\`

\## Installation

\`\`\`bash

git clone https://github.com/Y2H-0x/ESMAP/

cd ESMAP python -m venv venv source venv/bin/activate

python -m pip install -r requirements.txt python -m pip install -e . esmap

\`\`\`

\## Usage

\`\`\`bash

python esmap.py

\`\`\`

The tool will ask for:

1\. \*\*Target:\*\* \`localhost\` or a loopback IP (for example \`192.0.0.1\`) or URL (for example \`google.com\`).

2\. \*\*Scan options:\*\* press Enter for the standard scan, or type your own.

\### Examples

![](image.png)

\> Results depend on the services running on your machine.

\> SYN scans and OS detection may require elevated privileges (for example \`sudo\`).

\## Reports

After a scan, you can optionally save the results as a TXT or JSON file. Reports are stored in the \`reports/\` directory.

\## Project Structure

\`\`\`

.

├── ezmap.py          # Entry point

├── ezmap\_app/

│   ├── \_\_init\_\_.py

│   ├── scanner.py    # Scan logic

│   └── reports.py    # Report generation

├── requirements.txt

└── README.md

\`\`\`

\## Legal Disclaimer

This tool is intended for \*\*educational purposes\*\* and \*\*authorized testing only\*\*. Only scan systems you own or have explicit permission to test. The author is not responsible for any misuse or damage caused by this tool.
