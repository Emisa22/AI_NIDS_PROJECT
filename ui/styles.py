"""Simple Clean CSS - No Overrides"""

import streamlit as st

def apply_custom_css():
    """Apply clean simple styling"""
    
    st.markdown("""
    <style>
    /* Main background */
    .stApp {
        background-color: #0f172a;
    }
    
    /* Text colors */
    .stMarkdown, .stText, .stCaption {
        color: #e2e8f0;
    }
    
    /* Metric cards */
    .stMetric {
        background-color: #1e293b;
        border-radius: 8px;
        padding: 8px;
    }
    
    /* Dataframe */
    .stDataFrame {
        background-color: #1e293b;
        border-radius: 8px;
    }
    
    /* Headers */
    h1, h2, h3, h4 {
        color: #f1f5f9 !important;
    }
    
    /* Sidebar */
    [data-testid="stSidebar"] {
        background-color: #0f172a;
        border-right: 1px solid #1e293b;
    }
    
    /* Buttons */
    .stButton button {
        background-color: #3b82f6;
        color: white;
        border-radius: 6px;
    }
    
    .stButton button:hover {
        background-color: #2563eb;
    }
    
    /* Info/Success/Warning boxes */
    .stAlert {
        background-color: #1e293b;
        border: 1px solid #334155;
    }
    </style>
    """, unsafe_allow_html=True)