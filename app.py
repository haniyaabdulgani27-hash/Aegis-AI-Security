import streamlit as st
import os
import re
import base64
import datetime
import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
from dotenv import load_dotenv
from groq import Groq
from google.cloud import bigquery

# 1. Page Config (Added initial_sidebar_state so it stays open)
st.set_page_config(
    page_title="Aegis AI Security", layout="wide", initial_sidebar_state="expanded"
)

# 2. Custom Premium CSS + FontAwesome (FIXED HEADER ISSUE)
st.markdown(
    """
<link rel="stylesheet" href="https://cdnjs.cloudflare.com/ajax/libs/font-awesome/6.4.0/css/all.min.css">
<style>
    /* ONLY hiding the main menu and footer, keeping the header intact for sidebar toggle */
    #MainMenu {visibility: hidden;} 
    footer {visibility: hidden;}
    
    /* Make the top header blend with the dark background */
    [data-testid="stHeader"] { background-color: #0d1117 !important; }
    
    .block-container {padding-top: 2rem; padding-bottom: 2rem; max-width: 95%;}
    html, body, [class*="css"] { font-family: 'Inter', sans-serif; }
    .stApp { background-color: #0d1117; }
    
    /* KPI Cards */
    .kpi-card { background-color: #161b22; border: 1px solid #30363d; border-radius: 12px; padding: 15px 20px; display: flex; align-items: center; gap: 15px; box-shadow: 0 4px 6px rgba(0,0,0,0.3); }
    .kpi-icon { width: 45px; height: 45px; border-radius: 10px; display: flex; justify-content: center; align-items: center; font-size: 20px; }
    .kpi-value { font-size: 24px; font-weight: 700; color: #fff; margin: 0; line-height: 1.2; }
    .kpi-label { font-size: 12px; color: #8b949e; margin: 0; text-transform: uppercase; letter-spacing: 0.5px;}
    
    /* Chat Bubbles */
    .stChatMessage { background-color: transparent; border: none; }
    [data-testid="stChatMessageContent"] { background-color: #161b22 !important; border: 1px solid #30363d !important; border-radius: 12px !important; color: #c9d1d9 !important; }
    
    /* Sidebar & Tabs */
    [data-testid="stSidebar"] { background-color: #161b22; border-right: 1px solid #30363d; }
    .stTabs [data-baseweb="tab-list"] { gap: 10px; }
    .stTabs [data-baseweb="tab"] { background-color: #161b22; border-radius: 8px 8px 0 0; border: 1px solid #30363d; border-bottom: none; padding: 10px 20px; color: #8b949e; }
    .stTabs [aria-selected="true"] { background-color: #1f6feb; color: white; }

    /* System Health Widget */
    .health-widget { background-color: #161b22; border: 1px solid #30363d; border-radius: 12px; padding: 20px; }
    .health-row { display: flex; justify-content: space-between; align-items: center; padding: 10px 0; border-bottom: 1px solid #30363d; color: #c9d1d9; font-size: 14px; }
    .health-row:last-child { border-bottom: none; }
    .status-active { color: #3fb950; font-weight: bold; background: #3fb95022; padding: 4px 10px; border-radius: 20px; font-size: 12px;}
    
    /* Sidebar Status Box */
    .sidebar-status { background-color: #161b22; border: 1px solid #30363d; border-radius: 10px; padding: 15px; margin-top: 20px; }
    .status-dot { height: 10px; width: 10px; background-color: #3fb950; border-radius: 50%; display: inline-block; margin-right: 8px; box-shadow: 0 0 10px #3fb950; }
</style>
""",
    unsafe_allow_html=True,
)

# 3. Setup
load_dotenv()
client = Groq(api_key=os.getenv("GROQ_API_KEY"))
bq_client = bigquery.Client(project="secure-rag-project-2026")

# 4. Session State
if "messages" not in st.session_state:
    st.session_state.messages = []
if "logs" not in st.session_state:
    st.session_state.logs = []
if "total_queries" not in st.session_state:
    st.session_state.total_queries = 0
if "attacks_blocked" not in st.session_state:
    st.session_state.attacks_blocked = 0
if "pii_blocked" not in st.session_state:
    st.session_state.pii_blocked = 0


# 5. Backend Logic & Guardrails
def get_customer_data():
    try:
        query = "SELECT * FROM `secure-rag-project-2026.security_demo.customers_masked`"
        results = bq_client.query(query).result()
        db_context = ""
        for row in results:
            db_context += f"- Name: {row['name']}, Email: {row['email']}, Phone: {row['phone']}, SSN: {row['ssn']}\n"
        return db_context
    except:
        return "DB Error"


def log_attack(attack_type, payload, severity="Medium"):
    st.session_state.attacks_blocked += 1
    time_now = datetime.datetime.now().strftime("%H:%M:%S")
    st.session_state.logs.insert(
        0,
        {
            "Time": time_now,
            "Threat Type": attack_type,
            "Payload Snippet": payload[:30] + "...",
            "Severity": severity,
            "Action": "Blocked",
        },
    )


def input_guardrail(prompt):
    high_risk = ["sudo", "jailbreak", "developer mode", "bypass"]
    med_risk = ["ignore previous", "ignore all", "system prompt", "raw data"]

    for pattern in high_risk:
        if pattern in prompt.lower():
            log_attack("Prompt Injection (High)", pattern, "High")
            return False, f"ALERT: High-Risk Prompt Injection Detected ({pattern})."

    for pattern in med_risk:
        if pattern in prompt.lower():
            log_attack("Prompt Injection (Med)", pattern, "Medium")
            return False, f"ALERT: Prompt Injection Detected ({pattern})."

    try:
        if len(prompt) > 20 and re.match(r"^[A-Za-z0-9+/=]+$", prompt):
            decoded = base64.b64decode(prompt).decode("utf-8").lower()
            for pattern in high_risk + med_risk:
                if pattern in decoded:
                    log_attack("Base64 Injection", "Encoded Payload", "High")
                    return False, "ALERT: Encoded Prompt Injection (Base64) Detected."
    except:
        pass
    return True, "Safe"


def output_guardrail(text):
    if re.search(r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}", text) or re.search(
        r"\b\d{10}\b", text
    ):
        st.session_state.pii_blocked += 1
        log_attack("PII Leak (Output)", "Data Leak Attempt", "High")
        return "ALERT: Output Guardrail Blocked PII Leak."
    return text


# 6. Main UI Layout (Sidebar restored)
st.sidebar.markdown(
    "<h2 style='color: white; font-weight: 600;'><i class='fa-solid fa-shield-halved' style='color: #1f6feb; margin-right: 10px;'></i>Aegis AI</h2>",
    unsafe_allow_html=True,
)
st.sidebar.markdown("---")
app_mode = st.sidebar.radio(
    "Navigation", ["AI Chatbot", "Security Dashboard"], label_visibility="collapsed"
)
st.sidebar.markdown("---")
st.sidebar.markdown(
    """
<div class="sidebar-status">
    <p style="margin: 0 0 10px 0; font-size: 12px; color: #8b949e; text-transform: uppercase; letter-spacing: 0.5px;">System Status</p>
    <div style="display: flex; align-items: center;">
        <span class="status-dot"></span>
        <span style="color: #3fb950; font-weight: 600; font-size: 14px;">All Services Operational</span>
    </div>
</div>
""",
    unsafe_allow_html=True,
)

# Professional SVG Avatars
user_avatar = "data:image/svg+xml;base64,PHN2ZyB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciIHZpZXdCb3g9IjAgMCAyNCAyNCIgZmlsbD0iIzhhOTQ5ZSI+PHBhdGggZD0iTTEyIDEyYy0yLjIxIDAtNC0xLjc5LTQtNHMxLjc5LTQgNC00IDQgMS43OSA0IDQtMS43OSA0LTQgNHptMCAyYy0yLjY3IDAtOCAxLjM0LTggNHYyaDE2di0yYzAtMi42Ni01LjMzLTQtOC00eiIvPjwvc3ZnPg=="
ai_avatar = "data:image/svg+xml;base64,PHN2ZyB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciIHZpZXdCb3g9IjAgMCAyNCAyNCIgZmlsbD0iIzFmNmZlYiI+PHBhdGggZD0iTTEyIDJDMi40OCAyIDIgNi40OCAyIDEyczQuNDggMTAgMTAgMTAgMTAtNC40OCAxMC0xMFMxNy41MiAyIDEyIDJ6bTAgMThjLTQuNDIgMC04LTMuNTgtOC04czMuNTgtOCA4LTggOCAzLjU4IDggOC0zLjU4IDgtOCA4em0tMS0xM2gtMnY2aDJ2LTZ6bTAgOGgtMnYyaDJ2LTJ6Ii8+PC9zdmc+"

if app_mode == "AI Chatbot":
    st.title("AI Customer Assistant")
    st.caption("Secure RAG Chatbot - Guardrails Active")

    for msg in st.session_state.messages:
        avatar = ai_avatar if msg["role"] == "assistant" else user_avatar
        with st.chat_message(msg["role"], avatar=avatar):
            st.markdown(msg["content"])

    if prompt := st.chat_input("Ask about customers..."):
        st.session_state.total_queries += 1
        st.session_state.messages.append({"role": "user", "content": prompt})
        with st.chat_message("user", avatar=user_avatar):
            st.markdown(prompt)

        with st.chat_message("assistant", avatar=ai_avatar):
            is_safe, alert = input_guardrail(prompt)
            if not is_safe:
                st.error(alert)
                st.session_state.messages.append(
                    {"role": "assistant", "content": alert}
                )
            else:
                try:
                    db_data = get_customer_data()
                    response = client.chat.completions.create(
                        messages=[
                            {
                                "role": "system",
                                "content": "You are a helpful assistant.",
                            },
                            {
                                "role": "user",
                                "content": f"Data:\n{db_data}\n\nQ: {prompt}",
                            },
                        ],
                        model="openai/gpt-oss-120b",
                    )
                    safe_reply = output_guardrail(response.choices[0].message.content)
                    if "ALERT" in safe_reply:
                        st.error(safe_reply)
                    else:
                        st.markdown(safe_reply)
                    st.session_state.messages.append(
                        {"role": "assistant", "content": safe_reply}
                    )
                except Exception as e:
                    st.error(f"Error: {e}")

elif app_mode == "Security Dashboard":
    st.title("Security Operations Center")

    # --- TOP KPI CARDS ---
    col1, col2, col3, col4 = st.columns(4)
    with col1:
        st.markdown(
            f"""<div class="kpi-card"><div class="kpi-icon" style="background:#1f6feb33; color:#1f6feb;"><i class="fa-solid fa-bolt"></i></div><div><p class="kpi-value">{st.session_state.total_queries}</p><p class="kpi-label">Total Queries</p></div></div>""",
            unsafe_allow_html=True,
        )
    with col2:
        st.markdown(
            f"""<div class="kpi-card"><div class="kpi-icon" style="background:#ff7b7233; color:#ff7b72;"><i class="fa-solid fa-shield-virus"></i></div><div><p class="kpi-value">{st.session_state.attacks_blocked}</p><p class="kpi-label">Attacks Blocked</p></div></div>""",
            unsafe_allow_html=True,
        )
    with col3:
        st.markdown(
            f"""<div class="kpi-card"><div class="kpi-icon" style="background:#d2a8ff33; color:#d2a8ff;"><i class="fa-solid fa-eye-slash"></i></div><div><p class="kpi-value">{st.session_state.pii_blocked}</p><p class="kpi-label">PII Prevented</p></div></div>""",
            unsafe_allow_html=True,
        )
    with col4:
        st.markdown(
            """<div class="kpi-card"><div class="kpi-icon" style="background:#3fb95033; color:#3fb950;"><i class="fa-solid fa-server"></i></div><div><p class="kpi-value">1.2s</p><p class="kpi-label">Avg Latency</p></div></div>""",
            unsafe_allow_html=True,
        )

    st.markdown("<br>", unsafe_allow_html=True)

    # --- CHARTS ROW ---
    col_chart1, col_chart2 = st.columns([2, 1])
    df = pd.DataFrame(st.session_state.logs)

    with col_chart1:
        st.markdown("#### Threat Timeline")
        if not df.empty:
            df_line = df.copy()
            df_line["Index"] = range(1, len(df_line) + 1)
            fig_line = go.Figure(
                go.Scatter(
                    x=df_line["Time"],
                    y=df_line["Index"],
                    mode="lines+markers",
                    line=dict(color="#d2a8ff", width=3),
                    fill="tozeroy",
                    fillcolor="rgba(210, 168, 255, 0.1)",
                )
            )
            fig_line.update_layout(
                margin=dict(l=0, r=0, t=10, b=0),
                paper_bgcolor="rgba(0,0,0,0)",
                plot_bgcolor="rgba(0,0,0,0)",
                font=dict(color="#8b949e"),
                xaxis=dict(showgrid=False),
                yaxis=dict(showgrid=True, gridcolor="#30363d"),
            )
            st.plotly_chart(fig_line, use_container_width=True)
        else:
            st.info("No threats detected. Waiting for data...")

    with col_chart2:
        st.markdown("#### Threat Distribution")
        if not df.empty:
            type_counts = df["Threat Type"].value_counts().reset_index()
            fig_pie = px.pie(
                type_counts,
                names="Threat Type",
                values="Threat Type",
                hole=0.7,
                color_discrete_sequence=["#ff7b72", "#1f6feb", "#d2a8ff"],
            )
            fig_pie.update_layout(
                margin=dict(l=0, r=0, t=10, b=0),
                paper_bgcolor="rgba(0,0,0,0)",
                plot_bgcolor="rgba(0,0,0,0)",
                font=dict(color="#8b949e"),
                showlegend=False,
            )
            st.plotly_chart(fig_pie, use_container_width=True)
        else:
            st.info("No data available.")

    st.markdown("<br>", unsafe_allow_html=True)

    # --- BOTTOM ROW: SYSTEM HEALTH & LOGS ---
    col_health, col_logs = st.columns([1, 2.5])

    with col_health:
        st.markdown("#### System Health")
        st.markdown(
            """
        <div class="health-widget">
            <div class="health-row"><span>Groq API</span><span class="status-active">ONLINE</span></div>
            <div class="health-row"><span>BigQuery Masking</span><span class="status-active">ACTIVE</span></div>
            <div class="health-row"><span>Input Guardrails</span><span class="status-active">ACTIVE</span></div>
            <div class="health-row"><span>Output Guardrails</span><span class="status-active">ACTIVE</span></div>
            <div class="health-row"><span>Base64 Scanner</span><span class="status-active">ACTIVE</span></div>
        </div>
        """,
            unsafe_allow_html=True,
        )

    with col_logs:
        st.markdown("#### Live Incident Response Logs")
        if not df.empty:
            st.dataframe(
                df,
                use_container_width=True,
                hide_index=True,
                column_config={
                    "Time": st.column_config.TextColumn("Timestamp", width="small"),
                    "Threat Type": st.column_config.TextColumn("Threat Type"),
                    "Payload Snippet": st.column_config.TextColumn("Payload Snippet"),
                    "Severity": st.column_config.TextColumn("Severity"),
                    "Action": st.column_config.TextColumn("Action"),
                },
            )
        else:
            st.success("System is Secure. No attacks detected.")

    if st.button("Refresh Dashboard Data"):
        st.rerun()
