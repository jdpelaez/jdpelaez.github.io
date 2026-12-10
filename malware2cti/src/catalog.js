const FAMILIES=[
  {
    "name": "Clop",
    "aliases": [
      "Cl0p",
      "Clop"
    ],
    "id": "S0611"
  },
  {
    "name": "Qilin",
    "aliases": [
      "Agenda",
      "Qilin"
    ],
    "id": "S1242"
  },
  {
    "name": "Akira",
    "aliases": [
      "Akira"
    ],
    "id": "S1129"
  },
  {
    "name": "Akira v2",
    "aliases": [
      "Akira_v2",
      "Akira v2"
    ],
    "id": "S1194"
  },
  {
    "name": "RansomHub",
    "aliases": [
      "Ransom Hub",
      "RansomHub"
    ],
    "id": "S1212"
  },
  {
    "name": "LockBit 3.0",
    "aliases": [
      "LockBit Black",
      "LockBit 3",
      "LockBit3"
    ],
    "id": "S1202"
  },
  {
    "name": "LockBit 2.0",
    "aliases": [
      "LockBit 2",
      "LockBit2"
    ],
    "id": "S1199"
  },
  {
    "name": "Black Basta",
    "aliases": [
      "BlackBasta"
    ],
    "id": "S1070"
  },
  {
    "name": "BlackCat",
    "aliases": [
      "ALPHV",
      "Noberus",
      "Black Cat"
    ],
    "id": "S1068"
  },
  {
    "name": "Medusa",
    "aliases": [
      "Medusa Ransomware"
    ],
    "id": "S1244"
  },
  {
    "name": "Conti",
    "aliases": [],
    "id": "S0575"
  },
  {
    "name": "Ryuk",
    "aliases": [],
    "id": "S0446"
  },
  {
    "name": "WannaCry",
    "aliases": [
      "WanaCry",
      "WanaCrypt",
      "WanaCrypt0r",
      "WCry"
    ],
    "id": "S0366"
  }
];
const SOURCES=[
  {
    "id": "unit42",
    "name": "Unit 42"
  },
  {
    "id": "securelist",
    "name": "Securelist"
  },
  {
    "id": "msintel",
    "name": "Microsoft Threat Intelligence"
  },
  {
    "id": "planned0",
    "name": "Malpedia"
  },
  {
    "id": "planned1",
    "name": "ThreatMiner"
  },
  {
    "id": "planned2",
    "name": "ThreatFox"
  },
  {
    "id": "planned3",
    "name": "AlienVault OTX"
  },
  {
    "id": "planned4",
    "name": "Maltiverse"
  },
  {
    "id": "planned5",
    "name": "SOCRadar IOC Radar"
  },
  {
    "id": "planned6",
    "name": "Recorded Future Triage"
  },
  {
    "id": "planned7",
    "name": "FileScan.IO"
  },
  {
    "id": "planned8",
    "name": "Objective-See"
  },
  {
    "id": "mitregroup",
    "name": "MITRE ATT&CK — group profiles"
  },
  {
    "id": "ransomtracker",
    "name": "Ransomware.live"
  },
  {
    "id": "joe",
    "name": "Joe Sandbox"
  },
  {
    "id": "bazaar",
    "name": "MalwareBazaar"
  },
  {
    "id": "virusshare",
    "name": "VirusShare"
  },
  {
    "id": "vt",
    "name": "VirusTotal"
  },
  {
    "id": "anyrun",
    "name": "ANY.RUN"
  },
  {
    "id": "hybrid",
    "name": "Hybrid Analysis"
  },
  {
    "id": "mitre",
    "name": "MITRE ATT&CK"
  },
  {
    "id": "cisa",
    "name": "CISA"
  },
  {
    "id": "ncsc",
    "name": "UK NCSC"
  },
  {
    "id": "mycert",
    "name": "MyCERT"
  },
  {
    "id": "toscana",
    "name": "CSIRT Toscana"
  },
  {
    "id": "checkpoint",
    "name": "Check Point"
  },
  {
    "id": "certin",
    "name": "CERT-In"
  },
  {
    "id": "nvd",
    "name": "NIST NVD"
  },
  {
    "id": "circl",
    "name": "CIRCL Hashlookup"
  },
  {
    "id": "europol",
    "name": "Europol"
  },
  {
    "id": "sophos",
    "name": "Sophos"
  },
  {
    "id": "doj",
    "name": "US Department of Justice"
  },
  {
    "id": "microsoft",
    "name": "Microsoft Security Intelligence"
  }
];
const REFERENCES=[
  {
    "source": "msintel",
    "family": "Medusa",
    "title": "Microsoft Threat Intelligence — Medusa campaign protection guidance (April 2026)",
    "url": "https://www.microsoft.com/en-us/security/blog/2026/04/06/storm-1175-focuses-gaze-on-vulnerable-web-facing-assets-in-high-tempo-medusa-ransomware-operations/"
  },
  {
    "source": "unit42",
    "family": "Qilin",
    "title": "Unit 42 — PAN-OS CVE-2026-0257 mitigation and threat reporting",
    "url": "https://unit42.paloaltonetworks.com/active-exploitation-of-pan-os-cve-2026-0257/"
  },
  {
    "source": "securelist",
    "family": "Akira",
    "title": "Securelist — ransomware trends in 2026 (sector context)",
    "url": "https://securelist.com/state-of-ransomware-in-2026/119761/"
  },
  {
    "source": "securelist",
    "family": "Qilin",
    "title": "Securelist — ransomware trends in 2026 (sector context)",
    "url": "https://securelist.com/state-of-ransomware-in-2026/119761/"
  },
  {
    "source": "securelist",
    "family": "Clop",
    "title": "Securelist — desktop and IoT threat statistics, Q1 2026 (aggregate context)",
    "url": "https://securelist.com/malware-report-q1-2026-pc-iot-statistics/119828/"
  },
  {
    "source": "securelist",
    "family": "Akira",
    "title": "Securelist — desktop and IoT threat statistics, Q1 2026 (aggregate context)",
    "url": "https://securelist.com/malware-report-q1-2026-pc-iot-statistics/119828/"
  },
  {
    "source": "securelist",
    "family": "Qilin",
    "title": "Securelist — desktop and IoT threat statistics, Q1 2026 (aggregate context)",
    "url": "https://securelist.com/malware-report-q1-2026-pc-iot-statistics/119828/"
  },
  {
    "source": "securelist",
    "family": "Akira",
    "title": "Securelist — desktop and IoT threat statistics, Q2 2026 (aggregate context)",
    "url": "https://securelist.com/malware-report-q2-2026-pc-iot-statistics/120960/"
  },
  {
    "source": "securelist",
    "family": "Qilin",
    "title": "Securelist — desktop and IoT threat statistics, Q2 2026 (aggregate context)",
    "url": "https://securelist.com/malware-report-q2-2026-pc-iot-statistics/120960/"
  },
  {
    "source": "securelist",
    "family": "Qilin",
    "title": "Securelist — desktop and IoT threat statistics, Q3 2026 (aggregate context)",
    "url": "https://securelist.com/malware-report-q3-2026-pc-iot-statistics/121843/"
  },
  {
    "source": "cisa",
    "family": "Clop",
    "title": "CISA/FBI advisory announcement — AA23-158A",
    "url": "https://content.govdelivery.com/accounts/USDHSCISA/bulletins/35ec2f8"
  },
  {
    "source": "cisa",
    "family": "Akira",
    "title": "Updated Akira advisory announcement — AA24-109A",
    "url": "https://content.govdelivery.com/accounts/USDHSCISA/bulletins/3fb462a"
  },
  {
    "source": "cisa",
    "family": "RansomHub",
    "title": "RansomHub advisory announcement — AA24-242A",
    "url": "https://content.govdelivery.com/accounts/USDHSCISA/bulletins/3b1e0f5"
  },
  {
    "source": "ncsc",
    "family": "Clop",
    "title": "Ransomware, extortion and the cyber crime ecosystem",
    "url": "https://www.ncsc.gov.uk/paper/ransomware-extortion-and-the-cyber-crime-ecosystem"
  },
  {
    "source": "mycert",
    "family": "Qilin",
    "title": "MyCERT Qilin advisory MA-1300.032025",
    "url": "https://www.mycert.org.my/portal/advisory?id=MA-1300.032025"
  },
  {
    "source": "toscana",
    "family": "Qilin",
    "title": "CSIRT Italia alert on Qilin, relayed by CSIRT Toscana",
    "url": "https://csirt.regione.toscana.it/qilin-campagne-di-sfruttamento-sistematico-e-diffusione-del-ransomware-sul-territorio-nazionale-bl01-260528-csirt-ita/",
    "unverified": true
  },
  {
    "source": "checkpoint",
    "family": "Qilin",
    "title": "Qilin ransomware overview",
    "url": "https://www.checkpoint.com/cyber-hub/threat-prevention/ransomware/qilin-ransomware/"
  },
  {
    "source": "certin",
    "family": "RansomHub",
    "title": "CERT-In ransomware advisory CIVA-2024-2193",
    "url": "https://www.cert-in.org.in/s2cMainServlet?VACODE=CIVA-2024-2193&pageid=PUBVA01",
    "unverified": true
  },
  {
    "source": "cisa",
    "family": "LockBit",
    "title": "CISA and partners — Understanding LockBit",
    "url": "https://content.govdelivery.com/accounts/USDHSCISA/bulletins/35fffb4"
  },
  {
    "source": "ncsc",
    "family": "LockBit",
    "title": "NCSC — International advisory on LockBit",
    "url": "https://www.ncsc.gov.uk/news/ncsc-international-partners-lockbit-ransomware-threat"
  },
  {
    "source": "ncsc",
    "family": "LockBit",
    "title": "NCSC — Disruption of LockBit ransomware operation",
    "url": "https://www.ncsc.gov.uk/news/ncsc-statement-on-law-enforcement-disruption-of-lockbit-ransomware-operation"
  },
  {
    "source": "europol",
    "family": "LockBit",
    "title": "Europol — International disruption of LockBit",
    "url": "https://www.europol.europa.eu/node/5666"
  },
  {
    "source": "cisa",
    "family": "LockBit 2.0",
    "title": "CISA — FBI advisory on LockBit 2.0",
    "url": "https://content.govdelivery.com/accounts/USDHSCISA/bulletins/309855e"
  },
  {
    "source": "cisa",
    "family": "BlackCat",
    "title": "CISA — FBI advisory on BlackCat / ALPHV",
    "url": "https://content.govdelivery.com/accounts/USDHSCISA/bulletins/314a4c4"
  },
  {
    "source": "doj",
    "family": "BlackCat",
    "title": "DOJ — Cybercrime enforcement fact sheet",
    "url": "https://www.justice.gov/criminal/criminal-ccips/fact-sheet-ccips-enforcement-actions-combat-cybercrime"
  },
  {
    "source": "cisa",
    "family": "Black Basta",
    "title": "USFA — CISA and partners' Black Basta advisory announcement",
    "url": "https://content.govdelivery.com/accounts/USDHSFACIR/bulletins/39cf54d"
  },
  {
    "source": "cisa",
    "family": "Medusa",
    "title": "CISA — Medusa advisory update",
    "url": "https://content.govdelivery.com/accounts/USDHSCISA/bulletins/4258863"
  },
  {
    "source": "cisa",
    "family": "MedusaLocker",
    "title": "CISA — MedusaLocker advisory",
    "url": "https://content.govdelivery.com/accounts/USDHSCISA/bulletins/31e6f7d"
  },
  {
    "source": "cisa",
    "family": "Ghost",
    "title": "CISA — Ghost (Cring) advisory",
    "url": "https://content.govdelivery.com/accounts/USDHSCISA/bulletins/3d3256d"
  },
  {
    "source": "cisa",
    "family": "Interlock",
    "title": "CISA — Protecting against Interlock",
    "url": "https://content.govdelivery.com/accounts/USDHSCISA/bulletins/3ea9898"
  },
  {
    "source": "cisa",
    "family": "Gunra",
    "title": "CISA — Gunra joint advisory",
    "url": "https://content.govdelivery.com/accounts/USDHSCISA/bulletins/4244745"
  },
  {
    "source": "cisa",
    "family": "SafePay",
    "title": "CISA — SafePay joint advisory",
    "url": "https://content.govdelivery.com/accounts/USDHSCISA/bulletins/42fd782"
  },
  {
    "source": "sophos",
    "family": "Qilin",
    "title": "Sophos — Ransomware survival guide (family overview)",
    "url": "https://www.sophos.com/en-us/content/ransomware-survival-guide"
  },
  {
    "source": "sophos",
    "family": "Qilin",
    "title": "Sophos — Threat Intelligence Executive Report, volume 2025 no. 5",
    "url": "https://www.sophos.com/en-us/blog/threat-intelligence-executive-report-volume-2025-number-5"
  },
  {
    "source": "sophos",
    "family": "Akira",
    "title": "Sophos — Threat Intelligence Executive Report, volume 2025 no. 5",
    "url": "https://www.sophos.com/en-us/blog/threat-intelligence-executive-report-volume-2025-number-5"
  },
  {
    "source": "microsoft",
    "family": "Qilin",
    "title": "Microsoft — Linux Qilin threat description and safety guidance",
    "url": "https://www.microsoft.com/en-us/wdsi/threats/malware-encyclopedia-description?Name=Ransom%3ALinux%2FQilin%21rfn"
  },
  {
    "source": "europol",
    "family": "KillSec",
    "title": "Europol — Law-enforcement disruption of KillSec",
    "url": "https://www.europol.europa.eu/media-press/newsroom/news/teenager-suspected-of-leading-killsec-ransomware-group-law-enforcement-seizes-servers-and-leak-site"
  },
  {
    "source": "anyrun",
    "family": "Medusa",
    "title": "ANY.RUN — Medusa family overview",
    "url": "https://any.run/malware-trends/medusa/"
  },
  {
    "source": "mitregroup",
    "family": "Medusa",
    "title": "MITRE ATT&CK — Medusa Group G1051",
    "url": "https://attack.mitre.org/groups/G1051/"
  },
  {
    "source": "microsoft",
    "family": "Medusa",
    "title": "Microsoft Defender — Medusa threat description and protection guidance",
    "url": "https://www.microsoft.com/en-us/wdsi/threats/malware-encyclopedia-description?Name=Ransom%3AWin32%2FMedusa"
  },
  {
    "source": "ransomtracker",
    "family": "Medusa",
    "title": "Ransomware.live — Medusa group tracker (user-supplied; pending verification)",
    "url": "https://www.ransomware.live/group/medusa",
    "unverified": true
  }
];

const FILE_ADVISORIES=[
  {
    "family": "Qilin",
    "source": "EcuCERT",
    "publication_date": "2025-05-08",
    "reference": "https://www.ecucert.gob.ec/wp-content/uploads/2025/05/AL-2025-017-TTP-Qilin.pdf#page=3",
    "title": "AL-2025-017 · Table 2",
    "tlp": "CLEAR",
    "documented_file_indicators": 16,
    "classification": "Campaign-associated file indicators; binary identity and payload role not independently validated"
  }
];

const DOCUMENTED_FILE_RECORDS=[
  {
    "kind": "documented-file-indicator",
    "source": "EcuCERT",
    "family": "Qilin",
    "digests": {
      "md5": "64ca549e78ad1bd3a4bd2834b0f81080",
      "sha1": "493ff413528f752c5fce3ceabd89d2ab37397b86",
      "sha256": "93c16c11ffca4ede29338eac53ca9f7c4fbcf68b8ea85ea5ae91a9e00dc77f01"
    },
    "file_type": "",
    "publication_date": "2025-05-08",
    "first_seen": null,
    "reference": "https://www.ecucert.gob.ec/wp-content/uploads/2025/05/AL-2025-017-TTP-Qilin.pdf#page=3",
    "evidence": "AL-2025-017 · Table 2 · row 1",
    "status": "Published defensive IoC — campaign association",
    "confidence": "Source documented; payload not independently validated"
  },
  {
    "kind": "documented-file-indicator",
    "source": "EcuCERT",
    "family": "Qilin",
    "digests": {
      "md5": "eb6fff4ee0f03ae5191f11570ff221c5",
      "sha1": "c2dfbf554e068195ecc40bebd0617ce09ad65784",
      "sha256": "54ff98956c3a0a3bc03a5f43d2c801ebcc1255bed644c78bad55d7f7beebd294"
    },
    "file_type": "",
    "publication_date": "2025-05-08",
    "first_seen": null,
    "reference": "https://www.ecucert.gob.ec/wp-content/uploads/2025/05/AL-2025-017-TTP-Qilin.pdf#page=3",
    "evidence": "AL-2025-017 · Table 2 · row 2",
    "status": "Published defensive IoC — campaign association",
    "confidence": "Source documented; payload not independently validated"
  },
  {
    "kind": "documented-file-indicator",
    "source": "EcuCERT",
    "family": "Qilin",
    "digests": {
      "md5": "923c5af6fd29158b757fb876979d250b",
      "sha1": "6b3e3ff0495d39c85eca41f336bfd5ff92c97412",
      "sha256": "9e1f8165ca3265ef0ff2d479370518a5f3f4467cd31a7b4b006011621a2dd752"
    },
    "file_type": "",
    "publication_date": "2025-05-08",
    "first_seen": null,
    "reference": "https://www.ecucert.gob.ec/wp-content/uploads/2025/05/AL-2025-017-TTP-Qilin.pdf#page=3",
    "evidence": "AL-2025-017 · Table 2 · row 3",
    "status": "Published defensive IoC — campaign association",
    "confidence": "Source documented; payload not independently validated"
  },
  {
    "kind": "documented-file-indicator",
    "source": "EcuCERT",
    "family": "Qilin",
    "digests": {
      "md5": "31edb01d243e8d989eb7e5aeeeef54dc",
      "sha1": "05f60fc706754b317ffc7839a2b0490f7cd6f71d",
      "sha256": "e4882b8e8e414e983cf003a5c4038043002a004b63c4f0844a15268332597e80"
    },
    "file_type": "",
    "publication_date": "2025-05-08",
    "first_seen": null,
    "reference": "https://www.ecucert.gob.ec/wp-content/uploads/2025/05/AL-2025-017-TTP-Qilin.pdf#page=3",
    "evidence": "AL-2025-017 · Table 2 · row 4",
    "status": "Published defensive IoC — campaign association",
    "confidence": "Source documented; payload not independently validated"
  },
  {
    "kind": "documented-file-indicator",
    "source": "EcuCERT",
    "family": "Qilin",
    "digests": {
      "md5": "a7ab0969bf6641cd0c7228ae95f6d217",
      "sha1": "002971b6d178698bf7930b5b89c201750d80a07e",
      "sha256": "117fc30c25b1f28cd923b530ab9f91a0a818925b0b89b8bc9a7f820a9e630464"
    },
    "file_type": "",
    "publication_date": "2025-05-08",
    "first_seen": null,
    "reference": "https://www.ecucert.gob.ec/wp-content/uploads/2025/05/AL-2025-017-TTP-Qilin.pdf#page=3",
    "evidence": "AL-2025-017 · Table 2 · row 5",
    "status": "Published defensive IoC — campaign association",
    "confidence": "Source documented; payload not independently validated"
  },
  {
    "kind": "documented-file-indicator",
    "source": "EcuCERT",
    "family": "Qilin",
    "digests": {
      "md5": "417ad60624345ef85e648038e18902ab",
      "sha1": "e18e6f975ef8fce97790fb8ae583caad1ec7d5b3",
      "sha256": "555964b2fed3cced4c75a383dd4b3cf02776dae224f4848dcc03510b1de4dbf4"
    },
    "file_type": "ELF (filename suffix in Table 3)",
    "publication_date": "2025-05-08",
    "first_seen": null,
    "reference": "https://www.ecucert.gob.ec/wp-content/uploads/2025/05/AL-2025-017-TTP-Qilin.pdf#page=3",
    "evidence": "AL-2025-017 · Table 2 · row 6",
    "status": "Published defensive IoC — campaign association",
    "confidence": "Source documented; payload not independently validated"
  },
  {
    "kind": "documented-file-indicator",
    "source": "EcuCERT",
    "family": "Qilin",
    "digests": {
      "md5": "e01776ec67b9f1ae780c3e24ecc4bf06",
      "sha1": "3ef805009f8694e78699932563c09ac3b6bc08a5",
      "sha256": "0629cd5e187174cb69f3489675f8c84cc0236f11f200be384ed6c1a9aa1ce7a1"
    },
    "file_type": "ELF (filename suffix in Table 3)",
    "publication_date": "2025-05-08",
    "first_seen": null,
    "reference": "https://www.ecucert.gob.ec/wp-content/uploads/2025/05/AL-2025-017-TTP-Qilin.pdf#page=3",
    "evidence": "AL-2025-017 · Table 2 · row 7",
    "status": "Published defensive IoC — campaign association",
    "confidence": "Source documented; payload not independently validated"
  },
  {
    "kind": "documented-file-indicator",
    "source": "EcuCERT",
    "family": "Qilin",
    "digests": {
      "md5": "63b89a42c39b2b56aae433712f96f619",
      "sha1": "50927809fa3f1ec408d7a1715a714831f41160db",
      "sha256": "bf9fc34ef4734520a1f65c1ec0a91b563bf002ac63982cbd2df10791493e9147"
    },
    "file_type": "",
    "publication_date": "2025-05-08",
    "first_seen": null,
    "reference": "https://www.ecucert.gob.ec/wp-content/uploads/2025/05/AL-2025-017-TTP-Qilin.pdf#page=3",
    "evidence": "AL-2025-017 · Table 2 · row 8",
    "status": "Published defensive IoC — campaign association",
    "confidence": "Source documented; payload not independently validated"
  },
  {
    "kind": "documented-file-indicator",
    "source": "EcuCERT",
    "family": "Qilin",
    "digests": {
      "md5": "d0a711e4a51891ddf00f704d508b1ef2",
      "sha1": "d9ea05933353d1f32b18696877a3396140022f03",
      "sha256": "cd27a31e618fe93df37603e5ece3352a91f27671ee73bdc8ce9ad793cad72a0f"
    },
    "file_type": "",
    "publication_date": "2025-05-08",
    "first_seen": null,
    "reference": "https://www.ecucert.gob.ec/wp-content/uploads/2025/05/AL-2025-017-TTP-Qilin.pdf#page=3",
    "evidence": "AL-2025-017 · Table 2 · row 9",
    "status": "Published defensive IoC — campaign association",
    "confidence": "Source documented; payload not independently validated"
  },
  {
    "kind": "documented-file-indicator",
    "source": "EcuCERT",
    "family": "Qilin",
    "digests": {
      "md5": "14dec91fdcaab96f51382a43adb84016",
      "sha1": "a85d9d2a3913011cd282abc7d9711b2346c23899",
      "sha256": "37546b811e369547c8bd631fa4399730d3bdaff635e744d83632b74f44f56cf6"
    },
    "file_type": "",
    "publication_date": "2025-05-08",
    "first_seen": null,
    "reference": "https://www.ecucert.gob.ec/wp-content/uploads/2025/05/AL-2025-017-TTP-Qilin.pdf#page=4",
    "evidence": "AL-2025-017 · Table 2 · row 10",
    "status": "Published defensive IoC — campaign association",
    "confidence": "Source documented; payload not independently validated"
  },
  {
    "kind": "documented-file-indicator",
    "source": "EcuCERT",
    "family": "Qilin",
    "digests": {
      "md5": "88bb86494cb9411a9692f9c8e67ed32c",
      "sha1": "82f8060575de96dc4edc4f7b02ec31ba7637fa03",
      "sha256": "c26ce932f3609ecd710a3a1ca7f7b96f1b103a11b49a86e9423e03664eaabd40"
    },
    "file_type": "DLL (filename suffix in Table 3)",
    "publication_date": "2025-05-08",
    "first_seen": null,
    "reference": "https://www.ecucert.gob.ec/wp-content/uploads/2025/05/AL-2025-017-TTP-Qilin.pdf#page=4",
    "evidence": "AL-2025-017 · Table 2 · row 11",
    "status": "Published defensive IoC — campaign association",
    "confidence": "Source documented; payload not independently validated"
  },
  {
    "kind": "documented-file-indicator",
    "source": "EcuCERT",
    "family": "Qilin",
    "digests": {
      "md5": "470d0261d18ed69990ce94f05d940de1",
      "sha1": "890581fca724935118606a4d92dbc206f9eff04c",
      "sha256": "411b2ed12df1ace6559d3ea666c672617ce23e2ace06806bb53c55bcccb83303"
    },
    "file_type": "",
    "publication_date": "2025-05-08",
    "first_seen": null,
    "reference": "https://www.ecucert.gob.ec/wp-content/uploads/2025/05/AL-2025-017-TTP-Qilin.pdf#page=4",
    "evidence": "AL-2025-017 · Table 2 · row 12",
    "status": "Published defensive IoC — campaign association",
    "confidence": "Source documented; payload not independently validated"
  },
  {
    "kind": "documented-file-indicator",
    "source": "EcuCERT",
    "family": "Qilin",
    "digests": {
      "md5": "d67303ba66bcb4dd89de87c83f3f831f",
      "sha1": "34bfe0c8aa61f90ca03b7e80271d5a8afae0be4b",
      "sha256": "8e1eb0ad22236e325387fdb45aea63f318a672c5d035a21d7b3a64eeafb4c5a2"
    },
    "file_type": "",
    "publication_date": "2025-05-08",
    "first_seen": null,
    "reference": "https://www.ecucert.gob.ec/wp-content/uploads/2025/05/AL-2025-017-TTP-Qilin.pdf#page=4",
    "evidence": "AL-2025-017 · Table 2 · row 13",
    "status": "Published defensive IoC — campaign association",
    "confidence": "Source documented; payload not independently validated"
  },
  {
    "kind": "documented-file-indicator",
    "source": "EcuCERT",
    "family": "Qilin",
    "digests": {
      "md5": "440810b008eed766f085b69b1723f54b",
      "sha1": "9692644974071cd484455e355f8d79ce8c486e20",
      "sha256": "aa0772fc6784799d59649654879c2b4a23919cda410bede0162751e6d6d6b558"
    },
    "file_type": "",
    "publication_date": "2025-05-08",
    "first_seen": null,
    "reference": "https://www.ecucert.gob.ec/wp-content/uploads/2025/05/AL-2025-017-TTP-Qilin.pdf#page=4",
    "evidence": "AL-2025-017 · Table 2 · row 14",
    "status": "Published defensive IoC — campaign association",
    "confidence": "Source documented; payload not independently validated"
  },
  {
    "kind": "documented-file-indicator",
    "source": "EcuCERT",
    "family": "Qilin",
    "digests": {
      "md5": "6b7eeb860917aa44982d8bd2d971aff1",
      "sha1": "d4e3a066e1c1a21e3d44f2ef81a94aec42f5df11",
      "sha256": "ebb2a1b46a13c308ffe62dda4d9da316d550433707b2c2a38ad710ea4456c608"
    },
    "file_type": "",
    "publication_date": "2025-05-08",
    "first_seen": null,
    "reference": "https://www.ecucert.gob.ec/wp-content/uploads/2025/05/AL-2025-017-TTP-Qilin.pdf#page=4",
    "evidence": "AL-2025-017 · Table 2 · row 15",
    "status": "Published defensive IoC — campaign association",
    "confidence": "Source documented; payload not independently validated"
  },
  {
    "kind": "documented-file-indicator",
    "source": "EcuCERT",
    "family": "Qilin",
    "digests": {
      "md5": "a42d36f1af2c396e645ffa356fa47a1e",
      "sha1": "5914e976598ece1a271a60615a17420319a77812",
      "sha256": "ceed9fdce420c0558e56bb705664d59f67d62c12d7356ca8643908261638b256"
    },
    "file_type": "",
    "publication_date": "2025-05-08",
    "first_seen": null,
    "reference": "https://www.ecucert.gob.ec/wp-content/uploads/2025/05/AL-2025-017-TTP-Qilin.pdf#page=4",
    "evidence": "AL-2025-017 · Table 2 · row 16",
    "status": "Published defensive IoC — campaign association",
    "confidence": "Source documented; payload not independently validated"
  }
];
