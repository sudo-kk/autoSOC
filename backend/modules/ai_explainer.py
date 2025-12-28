import google.generativeai as genai
import os

def explain_incident(incident_type, timeline, recommendations):
    api_key = os.getenv("GEMINI_API_KEY")
    if not api_key:
        return "Gemini API Key not found. Please set GEMINI_API_KEY environment variable."

    try:
        genai.configure(api_key=api_key)
        
        prompt = f"""
        Generate a concise, high-impact **Executive Security Brief** for the following cybersecurity incident. 
        Target audience: Non-technical executives.
        Format: Markdown (bullet points, bold key terms).

        **Context:**
        - **Incident Type:** {incident_type}
        - **Timeline:** {timeline}
        - **System Recs:** {recommendations}

        **Response Structure:**
        1. **Executive Summary:** One clear sentence describing the attack.
        2. **Attack Analysis:**
           - **Vector:** How they attacked (e.g. "Credential stuffing via SSH").
           - **Status:** Successful or Failed?
        3. **Business Impact:** Bullet points on risks (Data Loss, Downtime).
        4. **Immediate Actions:** What should be done *right now*.

        **Constraints:**
        - Keep it strictly under 150 words.
        - Use emojis for sections (e.g. 🚨, 🛡️).
        - No long paragraphs. Use bullet points.
        """

        model = genai.GenerativeModel("gemini-2.5-flash") # Using latest stable flash model
        response = model.generate_content(prompt)
        return response.text
    except Exception as e:
        return f"AI Explanation unavailable: {str(e)}"

def classify_log_pattern(logs_context):
    api_key = os.getenv("GEMINI_API_KEY")
    if not api_key:
        return "Unknown Incident (AI Disabled)"

    try:
        genai.configure(api_key=api_key)
        
        # Take only first 10 relevant logs to save tokens/time
        logs_snippet = str(logs_context[:15])

        prompt = f"""
        Analyze these server logs and classify the cybersecurity incident type.
        Return ONLY the classification name (e.g., "SSH Brute Force", "SQL Injection", "Nmap Reconnaissance", "Distributed Denial of Service").
        Do not explain. Just the 3-5 word label.

        Logs:
        {logs_snippet}
        """

        model = genai.GenerativeModel("gemini-2.5-flash")
        response = model.generate_content(prompt)
        return response.text.strip()
    except Exception:
        return "Suspicious Activity (AI Classification Failed)"
    except Exception:
        return "Suspicious Activity (AI Classification Failed)"

def analyze_incident_optimized(logs_context, recommendations):
    """
    Optimized: Performs classification AND explanation in a SINGLE API call.
    Returns: Tuple (incident_type, ai_summary)
    """
    api_key = os.getenv("GEMINI_API_KEY")
    if not api_key:
        return "Unknown Incident", "AI Disabled"

    try:
        genai.configure(api_key=api_key)
        
        # Limit context
        logs_snippet = str(logs_context[:20])

        prompt = f"""
        You are a Cybersecurity Analyst. Analyze these high-fidelity logs and provide:
        1. A specific incident classification label (3-5 words).
        2. An executive summary report (Markdown).
        
        Logs:
        {logs_snippet}
        
        System Recommendations (for context only):
        {recommendations}
        
        Return a valid JSON object with EXACTLY this structure:
        {{
            "incident_type": "string (e.g. SSH Brute Force)",
            "summary": "markdown string (Executive Brief with emojis 🚨, bullets, <150 words)"
        }}
        """
        
        model = genai.GenerativeModel("gemini-2.5-flash", generation_config={"response_mime_type": "application/json"})
        response = model.generate_content(prompt)
        
        import json
        data = json.loads(response.text)
        return data.get("incident_type", "Unknown Incident"), data.get("summary", "Analysis failed")
        
    except Exception as e:
        return "AI Error", f"Optimization failed: {str(e)}"
