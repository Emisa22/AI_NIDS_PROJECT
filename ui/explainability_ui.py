"""AI Explainability UI with SHAP integration"""

import streamlit as st
import pandas as pd
import numpy as np
import matplotlib.pyplot as plt

def render_explainability(xai, detector):
    """Render AI Explainability page with SHAP"""
    
    st.markdown("""
    <div style="margin-bottom: 1.5rem;">
        <h1>AI Explainability</h1>
        <p style="color: #94a3b8;">Understanding how the AI detects intrusions using SHAP</p>
    </div>
    """, unsafe_allow_html=True)
    
    # Check if SHAP is available
    shap_available = xai is not None
    
    if not shap_available:
        st.warning("⚠️ SHAP not available. Showing model information instead.")
    
    # Model Info Section
    col1, col2 = st.columns(2)
    
    with col1:
        st.markdown('<div class="glass-card">', unsafe_allow_html=True)
        st.subheader("🧠 Model Architecture")
        model_info = detector.get_model_info()
        st.write(f"**Model Type:** {model_info['model_type']}")
        st.write(f"**Algorithm:** {model_info['algorithm']}")
        st.write(f"**Features Used:** Packet Size, Duration, Rate, Ports, TTL")
        st.markdown('</div>', unsafe_allow_html=True)
    
    with col2:
        st.markdown('<div class="glass-card">', unsafe_allow_html=True)
        st.subheader("📊 Performance Metrics")
        col1a, col2a = st.columns(2)
        with col1a:
            st.metric("Accuracy", f"{model_info['accuracy']*100:.1f}%")
            st.metric("Precision", f"{model_info['precision']*100:.1f}%")
        with col2a:
            st.metric("Recall", f"{model_info['recall']*100:.1f}%")
            st.metric("F1 Score", f"{model_info['f1_score']*100:.1f}%")
        st.markdown('</div>', unsafe_allow_html=True)
    
    st.markdown("---")
    
    # Feature Importance Section
    st.subheader("📊 Feature Importance Analysis")
    
    importance = xai.get_feature_importance()
    
    col1, col2 = st.columns(2)
    
    with col1:
        st.markdown('<div class="glass-card">', unsafe_allow_html=True)
        st.write("**Top Contributing Features:**")
        for feature, value in sorted(importance.items(), key=lambda x: x[1], reverse=True):
            st.progress(value, text=f"{feature}: {value*100:.1f}%")
        st.markdown('</div>', unsafe_allow_html=True)
    
    with col2:
        st.markdown('<div class="glass-card">', unsafe_allow_html=True)
        st.write("**How Features Impact Detection:**")
        st.markdown("""
        - **Packet Size ↑** → Higher attack probability (data exfiltration)
        - **Flow Duration ↑** → Higher attack probability (C2 channel)
        - **Packet Rate ↑** → Higher attack probability (DoS pattern)
        - **TTL ↓** → Higher attack probability (spoofed packets)
        - **Source Port** → High ports may indicate scanning
        """)
        st.markdown('</div>', unsafe_allow_html=True)
    
    st.markdown("---")
    
    # SHAP Visualization Section
    if shap_available:
        st.subheader("🎯 SHAP Model Explanation")
        
        st.markdown("""
        <div class="glass-card">
            <h4>What is SHAP?</h4>
            <p>SHAP (SHapley Additive exPlanations) shows how each feature contributes 
            to the model's prediction. Red features push towards "Attack", blue towards "Normal".</p>
        </div>
        """, unsafe_allow_html=True)
        
        # Interactive prediction explanation
        st.markdown("---")
        st.subheader("🔬 Try an Interactive Explanation")
        
        col1, col2, col3 = st.columns(3)
        
        with col1:
            packet_size = st.slider("Packet Size (bytes)", 40, 65500, 500)
        with col2:
            duration = st.slider("Flow Duration (sec)", 0.1, 300.0, 10.0)
        with col3:
            rate = st.slider("Packet Rate (pkt/sec)", 1, 500, 50)
        
        if st.button("🔍 Explain This Traffic", type="primary"):
            with st.spinner("Running SHAP analysis..."):
                features = [packet_size, duration, 64, 50000, 80, rate]
                explanation = xai.explain_prediction(features)
                
                if 'error' not in explanation:
                    st.success("✅ SHAP Analysis Complete")
                    
                    # Display SHAP values
                    st.markdown("### SHAP Value Analysis")
                    
                    # Create DataFrame for SHAP values
                    shap_df = pd.DataFrame({
                        'Feature': explanation['feature_names'],
                        'Feature Value': explanation['feature_values'],
                        'SHAP Value': explanation['shap_values'],
                        'Impact': ['⬆️ Positive (Attack)' if v > 0 else '⬇️ Negative (Normal)' 
                                  for v in explanation['shap_values']]
                    })
                    
                    st.dataframe(shap_df, use_container_width=True)
                    
                    # Show interpretation
                    st.markdown("### 📝 Interpretation")
                    positive_shap = [f"{name} ({val:.3f})" for name, val 
                                   in zip(explanation['feature_names'], explanation['shap_values']) 
                                   if val > 0]
                    negative_shap = [f"{name} ({val:.3f})" for name, val 
                                   in zip(explanation['feature_names'], explanation['shap_values']) 
                                   if val < 0]
                    
                    if positive_shap:
                        st.warning(f"⚠️ Features pushing toward ATTACK: {', '.join(positive_shap)}")
                    if negative_shap:
                        st.success(f"✅ Features pushing toward NORMAL: {', '.join(negative_shap)}")
                    
                    # Overall prediction
                    total_impact = sum(explanation['shap_values'])
                    if total_impact > 0:
                        st.error(f"🔴 Overall: This traffic is likely AN ATTACK (SHAP total: {total_impact:.3f})")
                    else:
                        st.success(f"🟢 Overall: This traffic is likely NORMAL (SHAP total: {total_impact:.3f})")
                else:
                    st.error(f"SHAP analysis error: {explanation['error']}")
    
    else:
        st.info("💡 Install SHAP for interactive feature explanations: `pip install shap`")
        
        # Show explanation without SHAP
        st.markdown('<div class="glass-card">', unsafe_allow_html=True)
        st.subheader("🎯 How XGBoost Makes Decisions")
        st.markdown("""
        **XGBoost Detection Process:**
        
        1. **Feature Extraction**: Packet size, duration, rate, ports, TTL
        2. **Tree Ensemble**: Multiple decision trees vote on classification
        3. **Probability Score**: 0-1 scale (0=normal, 1=attack)
        4. **Threshold Decision**: >0.85 = alert, <0.85 = normal
        
        **Confidence Levels:**
        - **95%+** : Critical - Immediate action required
        - **85-95%** : High - Investigate promptly
        - **75-85%** : Medium - Monitor closely
        - **<75%** : Low - Review if persistent
        """)
        st.markdown('</div>', unsafe_allow_html=True)
    
    # Footer
    st.markdown("---")
    st.caption("AI Explainability powered by SHAP (SHapley Additive exPlanations)")