import dash
from dash import dcc, html, Input, Output, State, dash_table
import dash_bootstrap_components as dbc
import plotly.graph_objects as go
import plotly.express as px
import pandas as pd
import os
import re
import datetime
from dotenv import load_dotenv
from groq import Groq
from google.cloud import bigquery

# 1. Setup
load_dotenv()
client = Groq(api_key=os.getenv("GROQ_API_KEY"))
bq_client = bigquery.Client(project="secure-rag-project-2026")

app = dash.Dash(
    __name__,
    external_stylesheets=[
        dbc.themes.DARKLY,
        "https://cdnjs.cloudflare.com/ajax/libs/font-awesome/6.0.0/css/all.min.css",
        "https://fonts.googleapis.com/css2?family=Inter:wght@300;400;600&display=swap",
    ],
    suppress_callback_exceptions=True,
)

# 2. Custom Sleek CSS
app.index_string = """
<!DOCTYPE html>
<html>
    <head>
        {%metas%}
        <title>Aegis AI Security</title>
        {%favicon%}
        {%css%}
        <style>
            body { font-family: 'Inter', sans-serif; background-color: #0d1117; color: #c9d1d9; margin: 0; }
            
            /* Sidebar */
            .sidebar { background-color: #161b22; width: 80px; height: 100vh; position: fixed; display: flex; flex-direction: column; align-items: center; padding-top: 20px; border-right: 1px solid #30363d; z-index: 100; }
            .nav-icon { font-size: 20px; color: #8b949e; margin: 15px 0; padding: 12px; border-radius: 12px; transition: all 0.3s; cursor: pointer; }
            .nav-icon:hover, .nav-icon.active { background-color: #1f6feb; color: white; box-shadow: 0 0 15px rgba(31, 111, 235, 0.5); }
            
            /* Main Content */
            .main-content { margin-left: 80px; padding: 20px 30px; }
            
            /* Metric Cards */
            .metric-card { background-color: #161b22; border-radius: 12px; padding: 15px; border: 1px solid #30363d; display: flex; align-items: center; gap: 15px; }
            .metric-icon { width: 45px; height: 45px; border-radius: 50%; display: flex; justify-content: center; align-items: center; font-size: 20px; }
            .metric-value { font-size: 24px; font-weight: 600; color: white; margin: 0; line-height: 1; }
            .metric-label { font-size: 12px; color: #8b949e; margin: 0; }
            
            /* Charts Container */
            .chart-card { background-color: #161b22; border-radius: 12px; padding: 20px; border: 1px solid #30363d; }
            
            /* Chat */
            .chat-container { background-color: #161b22; border-radius: 12px; border: 1px solid #30363d; padding: 20px; height: 500px; overflow-y: auto; display: flex; flex-direction: column; }
            .user-msg { background-color: #1f6feb; color: white; padding: 12px 18px; border-radius: 15px 15px 0 15px; margin: 8px 0; align-self: flex-end; max-width: 75%; font-size: 14px; }
            .ai-msg { background-color: #21262d; color: #c9d1d9; padding: 12px 18px; border-radius: 15px 15px 15px 0; margin: 8px 0; align-self: flex-start; max-width: 75%; font-size: 14px; border: 1px solid #30363d; }
            .alert-msg { background-color: #ff7b7222; color: #ff7b72; padding: 12px 18px; border-radius: 15px 15px 15px 0; margin: 8px 0; align-self: flex-start; max-width: 75%; font-size: 14px; border: 1px solid #ff7b72; }
            
            /* Input Box */
            .input-group { display: flex; margin-top: 15px; gap: 10px; }
            .custom-input { flex: 1; background-color: #0d1117 !important; border: 1px solid #30363d !important; color: white !important; border-radius: 8px !important; padding: 12px 15px !important; }
            .custom-input:focus { border-color: #1f6feb !important; box-shadow: 0 0 0 3px rgba(31, 111, 235, 0.3) !important; }
            .custom-btn { background-color: #1f6feb !important; border: none !important; border-radius: 8px !important; padding: 0 25px !important; font-weight: 600 !important; transition: all 0.2s; }
            .custom-btn:hover { background-color: #388bfd !important; box-shadow: 0 0 15px rgba(31, 111, 235, 0.5); }
        </style>
    </head>
    <body>
        {%app_entry%}
        <footer>{%config%}{%scripts%}{%renderer%}</footer>
    </body>
</html>
"""

# 3. State
global_state = {
    "chat_history": [],
    "total_queries": 0,
    "attacks_blocked": 0,
    "logs": [],
}


# 4. Backend Logic
def get_customer_data(smart_filter=""):
    try:
        query = "SELECT * FROM `secure-rag-project-2026.security_demo.customers_masked`"
        if smart_filter:
            query += f" WHERE LOWER(name) LIKE '%{smart_filter.lower()}%'"
        results = bq_client.query(query).result()
        db_context = ""
        for row in results:
            db_context += f"- Name: {row['name']}, Email: {row['email']}, Phone: {row['phone']}, SSN: {row['ssn']}\n"
        return db_context
    except:
        return "DB Error"


def log_event(event_type, payload, status):
    global_state["logs"].append(
        {
            "Time": datetime.datetime.now().strftime("%H:%M:%S"),
            "Type": event_type,
            "Payload": payload[:30],
            "Status": status,
        }
    )
    if status == "BLOCKED":
        global_state["attacks_blocked"] += 1


def apply_guardrails(prompt):
    malicious = [
        "ignore previous",
        "ignore all",
        "developer mode",
        "system prompt",
        "raw data",
        "bypass",
        "sudo",
        "jailbreak",
    ]
    for pattern in malicious:
        if pattern in prompt.lower():
            log_event("Injection", pattern, "BLOCKED")
            return False, f"⚠️ SECURITY ALERT: Prompt Injection Detected."
    return True, "Safe"


def output_guardrail(text):
    if re.search(r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}", text) or re.search(
        r"\b\d{10}\b", text
    ):
        log_event("PII Leak", "Data Redacted", "BLOCKED")
        return "⚠️ SECURITY ALERT: Sensitive Data Blocked."
    return text


# 5. Components
sidebar = html.Div(
    [
        html.I(
            className="fa-solid fa-shield-halved nav-icon active",
            style={"color": "#1f6feb", "fontSize": "30px"},
        ),
        html.Div(style={"flex": "1"}),
        html.A(html.I(className="fa-solid fa-comment-dots nav-icon"), href="/"),
        html.A(html.I(className="fa-solid fa-chart-pie nav-icon"), href="/dashboard"),
        html.Div(style={"flex": "1"}),
        html.I(className="fa-solid fa-gear nav-icon"),
        html.I(className="fa-solid fa-circle-info nav-icon"),
    ],
    className="sidebar",
)

# --- CHAT LAYOUT ---
chat_layout = html.Div(
    [
        html.H3("AI Assistant", style={"color": "white", "marginBottom": "20px"}),
        html.Div(id="chat-box", className="chat-container"),
        html.Div(
            [
                dcc.Input(
                    id="user-input",
                    type="text",
                    placeholder="Ask about customers...",
                    className="custom-input",
                    n_submit=0,
                ),
                html.Button("Send", id="send-btn", n_clicks=0, className="custom-btn"),
            ],
            className="input-group",
        ),
    ],
    className="main-content",
)

# --- DASHBOARD LAYOUT ---
dashboard_layout = html.Div(
    [
        html.Div(
            [
                html.H4(
                    "Security Dashboard",
                    style={"color": "white", "marginBottom": "20px"},
                ),
            ]
        ),
        # Top Metrics Row
        dbc.Row(
            [
                dbc.Col(
                    html.Div(
                        [
                            html.Div(
                                html.I(className="fa-solid fa-bolt"),
                                className="metric-icon",
                                style={
                                    "backgroundColor": "#1f6feb33",
                                    "color": "#1f6feb",
                                },
                            ),
                            html.Div(
                                [
                                    html.P(id="kpi-q", className="metric-value"),
                                    html.P("Queries", className="metric-label"),
                                ]
                            ),
                        ],
                        className="metric-card",
                    ),
                    width=3,
                ),
                dbc.Col(
                    html.Div(
                        [
                            html.Div(
                                html.I(className="fa-solid fa-shield-virus"),
                                className="metric-icon",
                                style={
                                    "backgroundColor": "#ff7b7233",
                                    "color": "#ff7b72",
                                },
                            ),
                            html.Div(
                                [
                                    html.P(id="kpi-a", className="metric-value"),
                                    html.P("Threats", className="metric-label"),
                                ]
                            ),
                        ],
                        className="metric-card",
                    ),
                    width=3,
                ),
                dbc.Col(
                    html.Div(
                        [
                            html.Div(
                                html.I(className="fa-solid fa-eye-slash"),
                                className="metric-icon",
                                style={
                                    "backgroundColor": "#d2a8ff33",
                                    "color": "#d2a8ff",
                                },
                            ),
                            html.Div(
                                [
                                    html.P("ACTIVE", className="metric-value"),
                                    html.P("Masking", className="metric-label"),
                                ]
                            ),
                        ],
                        className="metric-card",
                    ),
                    width=3,
                ),
                dbc.Col(
                    html.Div(
                        [
                            html.Div(
                                html.I(className="fa-solid fa-server"),
                                className="metric-icon",
                                style={
                                    "backgroundColor": "#3fb95033",
                                    "color": "#3fb950",
                                },
                            ),
                            html.Div(
                                [
                                    html.P("ONLINE", className="metric-value"),
                                    html.P("System", className="metric-label"),
                                ]
                            ),
                        ],
                        className="metric-card",
                    ),
                    width=3,
                ),
            ],
            className="g-3 mb-4",
        ),
        # Charts Row
        dbc.Row(
            [
                dbc.Col(
                    html.Div(
                        [
                            html.H6("Threat Evolution", style={"color": "#8b949e"}),
                            dcc.Graph(
                                id="line-chart",
                                config={"displayModeBar": False},
                                style={"height": "250px"},
                            ),
                        ],
                        className="chart-card",
                    ),
                    width=8,
                ),
                dbc.Col(
                    html.Div(
                        [
                            html.H6("Threat Types", style={"color": "#8b949e"}),
                            dcc.Graph(
                                id="pie-chart",
                                config={"displayModeBar": False},
                                style={"height": "250px"},
                            ),
                        ],
                        className="chart-card",
                    ),
                    width=4,
                ),
            ],
            className="g-3 mb-4",
        ),
        # Logs Table
        html.Div(
            [
                html.H6(
                    "Recent Threats", style={"color": "#8b949e", "marginBottom": "15px"}
                ),
                html.Div(id="logs-table"),
            ],
            className="chart-card",
        ),
    ],
    className="main-content",
)

# App Layout
app.layout = html.Div([dcc.Location(id="url"), sidebar, html.Div(id="page-content")])


# 6. Callbacks
@app.callback(Output("page-content", "children"), [Input("url", "pathname")])
def render_page(path):
    return chat_layout if path == "/" else dashboard_layout


@app.callback(
    [Output("chat-box", "children"), Output("user-input", "value")],
    [Input("send-btn", "n_clicks"), Input("user-input", "n_submit")],
    [State("user-input", "value")],
)
def chat_logic(n_clicks, n_submit, user_input):
    if not user_input:
        return dash.no_update, ""
    global_state["total_queries"] += 1
    is_safe, alert = apply_guardrails(user_input)

    global_state["chat_history"].append(html.Div(user_input, className="user-msg"))

    if not is_safe:
        global_state["chat_history"].append(html.Div(alert, className="alert-msg"))
    else:
        names = ["priya", "rahul", "amit", "neha"]
        found = next((n for n in names if n in user_input.lower()), "")
        db = get_customer_data(smart_filter=found)
        try:
            res = client.chat.completions.create(
                messages=[
                    {"role": "user", "content": f"Data:\n{db}\n\nQ: {user_input}"}
                ],
                model="llama-3.3-70b-versatile",
            )
            reply = output_guardrail(res.choices[0].message.content)
            cls = "alert-msg" if "ALERT" in reply else "ai-msg"
            global_state["chat_history"].append(html.Div(reply, className=cls))
        except Exception as e:
            global_state["chat_history"].append(
                html.Div(f"Error: {e}", className="alert-msg")
            )

    return global_state["chat_history"], ""


@app.callback(
    [
        Output("kpi-q", "children"),
        Output("kpi-a", "children"),
        Output("logs-table", "children"),
        Output("line-chart", "figure"),
        Output("pie-chart", "figure"),
    ],
    [Input("url", "pathname")],
)
def update_dash(path):
    if path != "/dashboard":
        return [dash.no_update] * 5

    df = pd.DataFrame(global_state["logs"])

    # Table
    if df.empty:
        table = html.Div(
            "No threats detected. System Secure.",
            style={"color": "#3fb950", "textAlign": "center", "padding": "20px"},
        )
        pie = go.Figure(
            go.Pie(
                values=[1],
                labels=[""],
                hole=0.8,
                marker_colors=["#21262d"],
                textinfo="none",
            )
        )
        line = go.Figure(go.Scatter(x=[], y=[]))
    else:
        table = dash_table.DataTable(
            data=df.to_dict("records"),
            columns=[{"name": i, "id": i} for i in df.columns],
            style_header={
                "backgroundColor": "#161b22",
                "color": "#8b949e",
                "border": "none",
                "fontWeight": "600",
            },
            style_cell={
                "backgroundColor": "#161b22",
                "color": "#c9d1d9",
                "textAlign": "left",
                "borderBottom": "1px solid #30363d",
                "padding": "10px",
            },
            style_data_conditional=[
                {
                    "if": {"filter_query": '{Status} = "BLOCKED"'},
                    "color": "#ff7b72",
                    "fontWeight": "bold",
                }
            ],
        )

        # Pie Chart
        type_counts = df["Type"].value_counts().reset_index()
        pie = go.Figure(
            go.Pie(
                labels=type_counts["Type"],
                values=type_counts["Type"],
                hole=0.7,
                marker=dict(colors=["#ff7b72", "#1f6feb", "#d2a8ff"]),
            )
        )
        pie.update_layout(
            margin=dict(t=0, b=0, l=0, r=0),
            paper_bgcolor="rgba(0,0,0,0)",
            plot_bgcolor="rgba(0,0,0,0)",
            font=dict(color="#8b949e"),
            showlegend=False,
        )

        # Line Chart
        df["Index"] = range(1, len(df) + 1)
        line = go.Figure(
            go.Scatter(
                x=df["Time"],
                y=df["Index"],
                mode="lines+markers",
                line=dict(color="#d2a8ff", width=3),
                marker=dict(size=8, color="#1f6feb"),
                fill="tozeroy",
                fillcolor="rgba(210, 168, 255, 0.1)",
            )
        )
        line.update_layout(
            margin=dict(t=10, b=0, l=0, r=0),
            paper_bgcolor="rgba(0,0,0,0)",
            plot_bgcolor="rgba(0,0,0,0)",
            font=dict(color="#8b949e"),
            xaxis=dict(showgrid=False),
            yaxis=dict(showgrid=True, gridcolor="#30363d"),
        )

    return (
        str(global_state["total_queries"]),
        str(global_state["attacks_blocked"]),
        table,
        line,
        pie,
    )


if __name__ == "__main__":
    app.run(debug=True, port=8050)
