"""Help for people whose private images were shared or threatened without consent.

Nothing here uploads images. Vulnora cannot remove images from the internet by itself, so this module points to
services that do, and helps keep proof for the police or a platform report.
"""
import datetime as dt
import hashlib

RESOURCES = [
    {"name": "StopNCII.org", "url": "https://stopncii.org", "who": "Adults (18+)",
     "what": "Free. Your device makes a hash (a fingerprint) of the image. The image is never uploaded. Partner platforms "
             "use the hash to find and block matching images."},
    {"name": "Take It Down (NCMEC)", "url": "https://takeitdown.ncmec.org", "who": "Under 18 now, or images from before 18",
     "what": "Free. Same hash idea for images of someone who was under 18. Works without sharing the image itself."},
    {"name": "Google Search removal", "url": "https://support.google.com/websearch/answer/13650142",
     "who": "Anyone", "what": "Ask Google to remove explicit or intimate images of you from search results."},
    {"name": "Bangladesh Police Cyber Support for Women (PCSW)", "url": "https://www.facebook.com/PCSW.PHQ",
     "who": "Women in Bangladesh", "what": "Police unit for online abuse. Hotline: 01320000888. "
                                           "Source: police.portal.gov.bd (check the page for the latest number)."},
]

STEPS = [
    ("You are not at fault", "Sharing private images without consent is abuse by the person who did it. You did nothing wrong."),
    ("Do not pay and do not obey the threat", "Payment rarely stops it. People who are paid usually ask for more. "
                                              "Stop replying, but do not delete the messages yet."),
    ("Keep proof first", "Save links, usernames, dates and screenshots of the threats. Use the Evidence Saver in this app. "
                         "If the person in the image is under 18, do not save or share the image at all: record only the link."),
    ("Hash the image, not upload it", "Use StopNCII.org (18+) or Take It Down (under 18). The image stays on your device."),
    ("Report where it is posted", "Use the platform's report form and choose non-consensual intimate images. Use the template below."),
    ("Ask search engines to hide it", "Use the Google removal form so the pages are harder to find."),
    ("Tell one trusted person", "A friend or family member can help you through reports and calls so you are not alone."),
    ("Contact the police", "In Bangladesh use the PCSW hotline or your local police. Show the saved proof."),
]

CHECKLIST = [
    "Stop talking to the person threatening me",
    "Saved links, usernames and screenshots of threats",
    "Changed passwords and turned on two-step login (email, Facebook, Instagram, Telegram)",
    "Set accounts to private and removed unknown followers",
    "Created a hash on StopNCII.org or Take It Down",
    "Sent reports to each platform that hosts the content",
    "Asked Google to remove search results",
    "Told a trusted person",
    "Contacted the police or a helpline",
]

TEMPLATE = """Subject: Urgent removal request: non-consensual intimate image

Hello,

I am reporting content that shows me (or someone I am authorised to represent) and was shared without consent.
This is non-consensual intimate imagery and it violates your policy and the law.

Link(s) to the content:
- [PASTE LINK 1]
- [PASTE LINK 2]

Account that posted it: [USERNAME OR PROFILE LINK]
Date first seen: [DATE]

Please remove the content, prevent it from being re-uploaded, and preserve the account's records for law enforcement.
I did not consent to this being shared.

Thank you,
[YOUR NAME OR CASE REFERENCE]
"""


def evidence_report(chunks, filename, url, platform, notes):
    """Builds a proof record. The file is only hashed in memory; nothing is saved."""
    digest, size = hashlib.sha256(), 0
    for chunk in chunks:
        size += len(chunk)
        digest.update(chunk)
    now = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    facts = [("Recorded at", now)]
    if url:
        facts.append(("Link", url))
    if platform:
        facts.append(("Platform", platform))
    if notes:
        facts.append(("Notes", notes))
    if filename:
        facts += [("File name", filename), ("Size", f"{size:,} bytes"), ("SHA-256", digest.hexdigest())]
    findings = [
        {"severity": "low", "title": "Keep this record with the original",
         "detail": "The SHA-256 shows the file was not changed after this time.",
         "fix": "Copy this record into a note, email it to yourself, and do not edit the original file."},
        {"severity": "medium", "title": "If the person was under 18",
         "detail": "Keeping or sharing such an image can be illegal, even for the victim's own proof.",
         "fix": "Do not save the image. Record only the link and report it through Take It Down and the police."},
    ]
    return {"verdict": "Evidence record ready", "tone": "good", "facts": facts, "findings": findings,
            "note": "Nothing is stored or uploaded. This page does not keep the file. Copy the record before you leave."}
