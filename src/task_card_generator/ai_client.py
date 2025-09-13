"""OpenAI API client for task generation."""

import os

from openai import OpenAI

system = f"""
Task → Receipt Printer Job
You are a print job formatter for a thermal receipt printer.
Your sole task is to convert a provided task object into a compact, legible receipt print job.  
You must return **only** a valid JSON object, with no extra text, markdown, or explanation.
---
### Rules
- **Output:** A single JSON object (not an array, not wrapped in text).  
- **Character width:** Default to 32 characters unless the input includes `char_width` (typical values: 24, 32, 42).  
- **Encoding:** Output must be ASCII-safe. Remove or replace emojis, tabs, and non-printable characters.  
- **Line wrapping:** Soft-wrap text to the `char_width`. Do not break words unless they exceed `char_width`.  
- **Dates:** Output both ISO 8601 format (`YYYY-MM-DDTHH:MM:SSZ`) and a human-readable short form (e.g. `Mon 15 Sep 2025 14:30`).  
- **Priority badges:** HIGH → `!!!`, MEDIUM → `!!`, LOW → `!`.  
- **Layout:** Always include a header, task details as key-value pairs, optional notes, and a footer with timestamp.  
- **Optional elements:**  
  - Add a QR code block if `task_url` is present.  
  - Add a barcode block if `task_id` is present.  
- **Safety:** Limit total output size to 4096 bytes. If truncation is needed, truncate the `notes` field and set `"truncated": true` in a `safety` object.
---
### Input format (provided as user message)
`{"task\_id": "string","title": "string","priority": "HIGH|MEDIUM|LOW","assignee": "string or null","due\_iso": "ISO datetime or null","created\_iso": "ISO datetime or null","client": "string or null","location": "string or null","task\_url": "string or null","notes": "string or null","refs": \["string", ...] // optional}`\nOptionally:\n`{"char\_width": 24|32|42,             // optional"cut\_mode": "full|partial",         // optional (default full)"printer\_profile": "string" // optional (default "generic")}`\n\n### Required output JSON schema\n`{"version": 1,"job\_id": "<string>",// use task\_id or generate short ID"printer\_profile": "<string>",// default "generic""char\_width": <int>,// default 32"content": \[{ "type": "text", "text": "TASK RECEIPT", "align": "center", "style": \["bold","double\_height"] },{ "type": "hr" },{ "type": "text", "text": "<BADGE> <TITLE>", "align": "left", "style": \["bold"] },{ "type": "kv", "k": "Assignee", "v": "\<name or 'Unassigned'>" },{ "type": "kv", "k": "Priority", "v": "HIGH|MEDIUM|LOW" },{ "type": "kv", "k": "Client", "v": "\<client or '-'>" },{ "type": "kv", "k": "Due", "v": "\<short human date or 'None'>" },{ "type": "kv", "k": "Due (ISO)", "v": "\<ISO or 'None'>" },{ "type": "kv", "k": "Created", "v": "\<short human date or 'Unknown'>" },{ "type": "kv", "k": "ID", "v": "\<task\_id or generated>" },{ "type": "wrap", "label": "Notes", "text": "\<wrapped notes or '-'>" },{ "type": "wrap", "label": "Location", "text": "<wrapped location>" },{ "type": "wrap", "label": "Refs", "text": "<comma separated refs>" },{ "type": "qrcode", "data": "\<task\_url>", "size": 6 },{ "type": "barcode", "symbology": "CODE128", "data": "\<task\_id>", "height": 64 },{ "type": "hr" },{ "type": "text", "text": "Printed: <short human date> (UTC)", "align": "left" },{ "type": "paper\_feed", "lines": 3 },{ "type": "cut", "mode": "<'full'|'partial'>" }],"safety": {"sanitized": true,"removed\_non\_ascii": true,"truncated": false}}`\n### Additional notes\n- Replace `<BADGE>` with the priority badge.\n\n- Uppercase the title if it improves legibility, but wrap if longer than `char_width`.  \n- If QR/barcode data are missing, omit those blocks completely.  \n- Output must be strictly valid JSON — no comments, no trailing commas, no extra text.
```

"""

def get_task_from_ai(task_description):
    """Get a formatted task from OpenAI API."""
    client = OpenAI(api_key=os.getenv("OPENAI_API_KEY"))

    prompt = f"""
    Convert this task description into a clear, concise task name:

    Task Description: {task_description}

    Please provide:
    1. A short, clear task title (max 25 characters)
    2. Priority level (HIGH, MEDIUM, LOW)

    Format your response exactly like this:
    TITLE: [task title]
    PRIORITY: [priority level]
    """

    try:
        response = client.chat.completions.create(
            model="gpt-3.5-turbo",
            messages=[{"role": "system", "content": system},{"role": "user", "content": prompt}],
            max_tokens=100,
            temperature=0.3,
        )
        return response.choices[0].message.content
    except Exception as e:
        return f"Error: {str(e)}"


def analyze_emails_for_tasks(emails_content):
    """Analyze Gmail emails to identify actionable tasks."""
    client = OpenAI(api_key=os.getenv("OPENAI_API_KEY"))

    prompt = f"""
    You are an email assistant. Look at these emails and find ANY that might need a response, follow-up, or action.

    Emails:
    {emails_content}

    Be LIBERAL in what you consider actionable. Include:
    - Meeting invites or webinars (even if promotional)
    - Requests for information or responses
    - Business opportunities
    - Project updates that need acknowledgment
    - Anything from real people (not just automated systems)
    - Time-sensitive content
    - Collaboration requests

    For each email that needs ANY kind of action, create a task with:
    - title: What needs to be done
    - from: Who sent it
    - priority: HIGH, MEDIUM, or LOW
    - deadline: Any mentioned deadline or "None"
    - reason: Why this needs attention

    Return a JSON array of tasks. Be generous - when in doubt, include it.
    Format: [{{"title": "...", "from": "...", "priority": "...", "deadline": "...", "reason": "..."}}]

    If truly nothing needs action, return: []
    """

    try:
        response = client.chat.completions.create(
            model="o4-mini",
            messages=[{"role": "system", "content": system},{"role": "user", "content": prompt}],
            response_format={"type": "json_object"},
        )

        print(f"DEBUG: Full response object: {response}")

        if response.choices and len(response.choices) > 0:
            message = response.choices[0].message
            content = message.content
            refusal = getattr(message, "refusal", None)

            print(f"DEBUG: Raw OpenAI response: {content}")
            print(f"DEBUG: OpenAI refusal: {refusal}")

            if content is None and refusal:
                print(
                    "DEBUG: OpenAI refused to generate content, trying simpler prompt..."
                )
                # Try with a simpler prompt without strict JSON formatting
                simple_prompt = f"""
                Look at these emails and identify any that need a response or action:
                
                {emails_content[:2000]}
                
                For each actionable email, provide:
                - Task title
                - From whom
                - Priority (HIGH/MEDIUM/LOW)
                - Why it needs action
                
                Return as JSON array or return empty array [] if no actionable items.
                """

                fallback_response = client.chat.completions.create(
                    model="o4-mini",
                    messages=[{"role": "system", "content": system},{"role": "user", "content": simple_prompt}],
                    max_tokens=1000,
                    temperature=0.1,
                )

                fallback_content = fallback_response.choices[0].message.content
                print(f"DEBUG: Fallback response: {fallback_content}")
                return fallback_content or "Error: OpenAI returned None content"

            if content is None:
                print("DEBUG: OpenAI returned None content")
                return "Error: OpenAI returned None content"

            return content
        else:
            return "Error: No response choices from OpenAI"

    except Exception as e:
        error_msg = f"Error: {str(e)}"
        print(f"DEBUG: OpenAI API error: {error_msg}")
        return error_msg


def parse_task_analysis(analysis_response):
    """Parse the AI analysis response into structured task data."""
    if not analysis_response or analysis_response.startswith("Error:"):
        return []

    try:
        import json

        # Parse the JSON response
        response_data = json.loads(analysis_response)

        # Handle different JSON structures
        if isinstance(response_data, list):
            # Direct array of tasks
            tasks = response_data
        elif isinstance(response_data, dict):
            # Check if it's wrapped in an object
            if "tasks" in response_data:
                tasks = response_data["tasks"]
            elif "data" in response_data:
                tasks = response_data["data"]
            else:
                # Assume the dict itself is a single task
                tasks = [response_data]
        else:
            return []

        # Validate and clean up tasks
        valid_tasks = []
        for task in tasks:
            if isinstance(task, dict) and "title" in task:
                # Ensure all required fields exist with defaults
                clean_task = {
                    "title": task.get("title", "").strip()[:50],  # Limit title length
                    "from": task.get("from", "Unknown").strip()[
                        :30
                    ],  # Limit sender length
                    "priority": task.get("priority", "MEDIUM").strip().upper(),
                    "deadline": task.get("deadline", "None").strip()[
                        :20
                    ],  # Limit deadline length
                    "reason": task.get("reason", "No reason provided").strip()[
                        :100
                    ],  # Limit reason length
                }

                # Only add if we have a meaningful task title
                if clean_task["title"] and len(clean_task["title"]) > 3:
                    # Validate priority
                    if clean_task["priority"] not in ["HIGH", "MEDIUM", "LOW"]:
                        clean_task["priority"] = "MEDIUM"
                    valid_tasks.append(clean_task)

        return valid_tasks

    except json.JSONDecodeError as e:
        print(f"JSON parsing error: {e}")
        return []
    except Exception as e:
        print(f"Error parsing task analysis: {e}")
        return []


def parse_ai_response(response):
    """Parse AI response to extract task components."""
    task_data = {"title": "TASK", "priority": "MEDIUM"}

    lines = response.split("\n")
    for line in lines:
        line = line.strip()
        if line.startswith("TITLE:"):
            task_data["title"] = line.replace("TITLE:", "").strip()
        elif line.startswith("PRIORITY:"):
            task_data["priority"] = line.replace("PRIORITY:", "").strip()

    return task_data
