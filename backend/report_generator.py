"""
NetworkVision - Report Generator (MODULE 10)
===============================================
Generates comprehensive security reports in PDF and CSV formats
with traffic summaries, attack analysis, top suspicious IPs,
AI findings, and recommendations.

Purpose:
    - Generate daily security reports
    - Include traffic summary (packets, bytes, unique IPs)
    - Include attack summary (counts by type)
    - List top 10 suspicious IPs with threat scores
    - Include AI findings summary
    - Provide security recommendations based on findings
    - Export as PDF (professional formatting) and CSV (data tables)
    - Save reports to reports/ directory with timestamp filenames
"""

import os
import csv
import json
from datetime import datetime, timedelta

from config import REPORTS_DIR, REPORT_COMPANY_NAME
from backend.logger import get_system_logger
from backend import database as db

logger = get_system_logger('ReportGenerator')

# Try to import ReportLab for PDF generation
try:
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
    from reportlab.lib.units import inch, mm
    from reportlab.platypus import (
        SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle,
        HRFlowable, PageBreak
    )
    from reportlab.lib.enums import TA_CENTER, TA_LEFT, TA_RIGHT
    REPORTLAB_AVAILABLE = True
except ImportError:
    REPORTLAB_AVAILABLE = False
    logger.warning('ReportLab not available — PDF generation disabled')

# Ensure reports directory exists
os.makedirs(REPORTS_DIR, exist_ok=True)


class ReportGenerator:
    """
    Security report generator producing PDF and CSV outputs.

    Pulls data from the database for the specified time period and
    generates formatted reports with summaries, charts data, and
    actionable recommendations.
    """

    def __init__(self):
        """Initialize the ReportGenerator."""
        logger.info('ReportGenerator initialized (PDF available: %s)',
                     REPORTLAB_AVAILABLE)

    def generate_daily_report(self, hours=24):
        """
        Generate a comprehensive daily security report.

        Args:
            hours: Number of hours to cover in the report

        Returns:
            Dict with paths to generated files and report summary
        """
        timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
        report_data = db.get_report_data(hours=hours)

        # Resolve IPs in top suspicious IPs for friendly presentation
        from backend.dns_resolver import dns_resolver
        for ip_record in report_data.get('top_suspicious_ips', []):
            if ip_record.get('source_ip'):
                ip_record['source_ip'] = dns_resolver.get_display_name(ip_record['source_ip'])

        results = {
            'timestamp': timestamp,
            'period_hours': hours,
            'files': [],
            'summary': {}
        }

        # Generate CSV report
        csv_path = self._generate_csv(report_data, timestamp)
        if csv_path:
            results['files'].append({
                'type': 'CSV',
                'path': csv_path,
                'filename': os.path.basename(csv_path)
            })

        # Generate PDF report
        if REPORTLAB_AVAILABLE:
            pdf_path = self._generate_pdf(report_data, timestamp)
            if pdf_path:
                results['files'].append({
                    'type': 'PDF',
                    'path': pdf_path,
                    'filename': os.path.basename(pdf_path)
                })

        # Generate summary
        results['summary'] = self._generate_summary(report_data)

        logger.info('Report generated: %d files for %dh period',
                     len(results['files']), hours)
        return results

    def _generate_csv(self, report_data, timestamp):
        """
        Generate CSV report with structured data tables.

        Args:
            report_data: Dict from database.get_report_data()
            timestamp: Timestamp string for filename

        Returns:
            Path to generated CSV file, or None on error
        """
        filepath = os.path.join(REPORTS_DIR, f'report_{timestamp}.csv')

        try:
            with open(filepath, 'w', newline='', encoding='utf-8') as f:
                writer = csv.writer(f)

                # Header
                writer.writerow(['NetworkVision Security Report'])
                writer.writerow([f'Generated: {datetime.now().strftime("%Y-%m-%d %H:%M:%S")}'])
                writer.writerow([f'Period: Last {report_data.get("period_hours", 24)} hours'])
                writer.writerow([])

                # Traffic Summary
                writer.writerow(['=== TRAFFIC SUMMARY ==='])
                traffic = report_data.get('traffic', {})
                writer.writerow(['Metric', 'Value'])
                writer.writerow(['Total Packets', traffic.get('total_packets', 0)])
                writer.writerow(['Total Bytes', traffic.get('total_bytes', 0)])
                writer.writerow(['Unique Source IPs', traffic.get('unique_src_ips', 0)])
                writer.writerow(['Unique Destination IPs', traffic.get('unique_dst_ips', 0)])
                writer.writerow([])

                # Protocol Distribution
                writer.writerow(['=== PROTOCOL DISTRIBUTION ==='])
                writer.writerow(['Protocol', 'Packet Count'])
                for proto in report_data.get('protocols', []):
                    writer.writerow([proto.get('protocol', ''), proto.get('count', 0)])
                writer.writerow([])

                # Alert Summary
                writer.writerow(['=== ALERT SUMMARY ==='])
                writer.writerow(['Alert Type', 'Severity', 'Count'])
                for alert in report_data.get('alerts', []):
                    writer.writerow([
                        alert.get('alert_type', ''),
                        alert.get('severity', ''),
                        alert.get('count', 0)
                    ])
                writer.writerow([])

                # Top Suspicious IPs
                writer.writerow(['=== TOP SUSPICIOUS IPs ==='])
                writer.writerow(['IP Address', 'Alert Count', 'Alert Types'])
                for ip in report_data.get('top_suspicious_ips', []):
                    writer.writerow([
                        ip.get('source_ip', ''),
                        ip.get('alert_count', 0),
                        ip.get('alert_types', '')
                    ])
                writer.writerow([])

                # AI Anomaly Summary
                writer.writerow(['=== AI ANOMALY DETECTION ==='])
                writer.writerow(['Classification', 'Count', 'Avg Score', 'Max Score'])
                for anomaly in report_data.get('anomalies', []):
                    writer.writerow([
                        anomaly.get('classification', ''),
                        anomaly.get('count', 0),
                        round(anomaly.get('avg_score', 0), 1),
                        round(anomaly.get('max_score', 0), 1)
                    ])
                writer.writerow([])

                # Recommendations
                writer.writerow(['=== RECOMMENDATIONS ==='])
                recommendations = self._generate_recommendations(report_data)
                for i, rec in enumerate(recommendations, 1):
                    writer.writerow([f'{i}. {rec}'])

            logger.info('CSV report generated: %s', filepath)
            return filepath

        except Exception as e:
            logger.error('CSV generation failed: %s', str(e))
            return None

    def _generate_pdf(self, report_data, timestamp):
        """
        Generate professional PDF report using ReportLab.

        Args:
            report_data: Dict from database.get_report_data()
            timestamp: Timestamp string for filename

        Returns:
            Path to generated PDF file, or None on error
        """
        filepath = os.path.join(REPORTS_DIR, f'report_{timestamp}.pdf')

        try:
            doc = SimpleDocTemplate(
                filepath,
                pagesize=A4,
                rightMargin=20 * mm,
                leftMargin=20 * mm,
                topMargin=20 * mm,
                bottomMargin=20 * mm
            )

            styles = getSampleStyleSheet()
            elements = []

            # Custom styles
            title_style = ParagraphStyle(
                'CustomTitle',
                parent=styles['Title'],
                fontSize=24,
                textColor=colors.HexColor('#00d4ff'),
                spaceAfter=10
            )
            subtitle_style = ParagraphStyle(
                'CustomSubtitle',
                parent=styles['Heading2'],
                fontSize=14,
                textColor=colors.HexColor('#666666'),
                spaceAfter=20
            )
            section_style = ParagraphStyle(
                'SectionHeader',
                parent=styles['Heading2'],
                fontSize=16,
                textColor=colors.HexColor('#1a1a2e'),
                spaceBefore=20,
                spaceAfter=10
            )
            body_style = ParagraphStyle(
                'CustomBody',
                parent=styles['Normal'],
                fontSize=10,
                leading=14
            )

            # ---- Title Page ----
            elements.append(Spacer(1, 50))
            elements.append(Paragraph(REPORT_COMPANY_NAME, title_style))
            elements.append(Paragraph('Network Security Report', subtitle_style))
            elements.append(HRFlowable(
                width='100%', thickness=2,
                color=colors.HexColor('#00d4ff')
            ))
            elements.append(Spacer(1, 20))
            elements.append(Paragraph(
                f'Generated: {datetime.now().strftime("%Y-%m-%d %H:%M:%S")}',
                body_style
            ))
            elements.append(Paragraph(
                f'Report Period: Last {report_data.get("period_hours", 24)} hours',
                body_style
            ))
            elements.append(Spacer(1, 30))

            # ---- Traffic Summary ----
            elements.append(Paragraph('1. Traffic Summary', section_style))
            traffic = report_data.get('traffic', {})
            traffic_data = [
                ['Metric', 'Value'],
                ['Total Packets', f'{traffic.get("total_packets", 0):,}'],
                ['Total Bytes', self._format_bytes(traffic.get('total_bytes', 0))],
                ['Unique Source IPs', str(traffic.get('unique_src_ips', 0))],
                ['Unique Destination IPs', str(traffic.get('unique_dst_ips', 0))]
            ]
            elements.append(self._create_table(traffic_data))
            elements.append(Spacer(1, 15))

            # Protocol Distribution
            protocols = report_data.get('protocols', [])
            if protocols:
                elements.append(Paragraph('Protocol Distribution', styles['Heading3']))
                proto_data = [['Protocol', 'Packet Count']]
                for p in protocols:
                    proto_data.append([p.get('protocol', ''), f'{p.get("count", 0):,}'])
                elements.append(self._create_table(proto_data))
                elements.append(Spacer(1, 15))

            # ---- Alert Summary ----
            elements.append(Paragraph('2. Security Alerts', section_style))
            alerts = report_data.get('alerts', [])
            if alerts:
                alert_data = [['Alert Type', 'Severity', 'Count']]
                for a in alerts:
                    alert_data.append([
                        a.get('alert_type', '').replace('_', ' '),
                        a.get('severity', ''),
                        str(a.get('count', 0))
                    ])
                elements.append(self._create_table(alert_data))
            else:
                elements.append(Paragraph(
                    'No security alerts were generated during this period.',
                    body_style
                ))
            elements.append(Spacer(1, 15))

            # ---- Top Suspicious IPs ----
            elements.append(Paragraph('3. Top Suspicious IP Addresses', section_style))
            top_ips = report_data.get('top_suspicious_ips', [])
            if top_ips:
                ip_data = [['IP Address', 'Alert Count', 'Alert Types']]
                for ip in top_ips:
                    ip_data.append([
                        ip.get('source_ip', ''),
                        str(ip.get('alert_count', 0)),
                        ip.get('alert_types', '').replace(',', ', ')
                    ])
                elements.append(self._create_table(ip_data))
            else:
                elements.append(Paragraph(
                    'No suspicious IP addresses identified.', body_style
                ))
            elements.append(Spacer(1, 15))

            # ---- AI Findings ----
            elements.append(Paragraph('4. AI Anomaly Detection Findings', section_style))
            anomalies = report_data.get('anomalies', [])
            if anomalies:
                ai_data = [['Classification', 'Count', 'Avg Score', 'Max Score']]
                for a in anomalies:
                    ai_data.append([
                        a.get('classification', ''),
                        str(a.get('count', 0)),
                        f'{a.get("avg_score", 0):.1f}',
                        f'{a.get("max_score", 0):.1f}'
                    ])
                elements.append(self._create_table(ai_data))
            else:
                elements.append(Paragraph(
                    'No anomalies detected by the AI engine.', body_style
                ))
            elements.append(Spacer(1, 15))

            # ---- Recommendations ----
            elements.append(Paragraph('5. Recommendations', section_style))
            recommendations = self._generate_recommendations(report_data)
            for i, rec in enumerate(recommendations, 1):
                elements.append(Paragraph(f'{i}. {rec}', body_style))
                elements.append(Spacer(1, 5))

            # ---- Footer ----
            elements.append(Spacer(1, 30))
            elements.append(HRFlowable(
                width='100%', thickness=1,
                color=colors.HexColor('#cccccc')
            ))
            elements.append(Spacer(1, 10))
            elements.append(Paragraph(
                f'This report was automatically generated by {REPORT_COMPANY_NAME}. '
                f'For questions, contact your security administrator.',
                ParagraphStyle('Footer', parent=body_style, fontSize=8,
                               textColor=colors.grey)
            ))

            # Build PDF
            doc.build(elements)
            logger.info('PDF report generated: %s', filepath)
            return filepath

        except Exception as e:
            logger.error('PDF generation failed: %s', str(e))
            return None

    @staticmethod
    def _create_table(data):
        """
        Create a formatted ReportLab table.

        Args:
            data: List of lists (rows × columns)

        Returns:
            Table object with styling
        """
        table = Table(data, hAlign='LEFT')
        table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#1a1a2e')),
            ('TEXTCOLOR', (0, 0), (-1, 0), colors.white),
            ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
            ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
            ('FONTSIZE', (0, 0), (-1, 0), 10),
            ('FONTSIZE', (0, 1), (-1, -1), 9),
            ('BOTTOMPADDING', (0, 0), (-1, 0), 8),
            ('TOPPADDING', (0, 0), (-1, 0), 8),
            ('BOTTOMPADDING', (0, 1), (-1, -1), 5),
            ('TOPPADDING', (0, 1), (-1, -1), 5),
            ('GRID', (0, 0), (-1, -1), 0.5, colors.HexColor('#dddddd')),
            ('ROWBACKGROUNDS', (0, 1), (-1, -1),
             [colors.white, colors.HexColor('#f5f5f5')]),
        ]))
        return table

    @staticmethod
    def _format_bytes(num_bytes):
        """Format byte count to human-readable string."""
        for unit in ['B', 'KB', 'MB', 'GB', 'TB']:
            if abs(num_bytes) < 1024:
                return f'{num_bytes:.1f} {unit}'
            num_bytes /= 1024
        return f'{num_bytes:.1f} PB'

    @staticmethod
    def _generate_recommendations(report_data):
        """
        Generate security recommendations based on report findings.

        Args:
            report_data: Dict from database.get_report_data()

        Returns:
            List of recommendation strings
        """
        recommendations = []
        alerts = report_data.get('alerts', [])
        top_ips = report_data.get('top_suspicious_ips', [])
        anomalies = report_data.get('anomalies', [])

        # Check for port scan alerts
        port_scan_alerts = [a for a in alerts if a.get('alert_type') == 'PORT_SCAN']
        if port_scan_alerts:
            total = sum(a.get('count', 0) for a in port_scan_alerts)
            recommendations.append(
                f'{total} port scan(s) detected. Review firewall rules and '
                f'consider implementing port knocking or fail2ban-style blocking.'
            )

        # Check for brute force alerts
        bf_alerts = [a for a in alerts if a.get('alert_type') == 'BRUTE_FORCE']
        if bf_alerts:
            total = sum(a.get('count', 0) for a in bf_alerts)
            recommendations.append(
                f'{total} brute force attempt(s) detected. Enforce strong password '
                f'policies, implement account lockout, and consider 2FA.'
            )

        # Check for suspicious IPs
        if top_ips:
            ips = [ip.get('source_ip', '') for ip in top_ips[:3]]
            recommendations.append(
                f'Top suspicious IPs: {", ".join(ips)}. '
                f'Consider blocking these IPs at the firewall level.'
            )

        # Check for AI anomalies
        malicious = [a for a in anomalies if a.get('classification') == 'Malicious']
        if malicious:
            recommendations.append(
                'AI engine detected malicious traffic patterns. '
                'Investigate network segments for potential compromise.'
            )

        # General recommendations
        if not recommendations:
            recommendations.append(
                'No significant threats detected. Continue monitoring '
                'and ensure all systems are up to date.'
            )

        recommendations.append(
            'Regularly update detection rules and retrain the AI model '
            'with recent traffic data for improved accuracy.'
        )
        recommendations.append(
            'Review network segmentation to limit lateral movement '
            'in case of a breach.'
        )

        return recommendations

    @staticmethod
    def _generate_summary(report_data):
        """
        Generate a summary dict of the report data for API responses.

        Args:
            report_data: Dict from database.get_report_data()

        Returns:
            Dict with key summary metrics
        """
        traffic = report_data.get('traffic', {})
        alerts = report_data.get('alerts', [])
        anomalies = report_data.get('anomalies', [])

        total_alert_count = sum(a.get('count', 0) for a in alerts)
        total_anomaly_count = sum(a.get('count', 0) for a in anomalies)

        return {
            'total_packets': traffic.get('total_packets', 0),
            'total_bytes': traffic.get('total_bytes', 0),
            'unique_src_ips': traffic.get('unique_src_ips', 0),
            'unique_dst_ips': traffic.get('unique_dst_ips', 0),
            'total_alerts': total_alert_count,
            'alert_types': len(alerts),
            'total_anomalies': total_anomaly_count,
            'anomaly_classifications': len(anomalies),
            'period_hours': report_data.get('period_hours', 24)
        }

    def get_available_reports(self):
        """
        List all available reports in the reports directory.

        Returns:
            List of dicts with filename, type, size, and modified date
        """
        reports = []
        try:
            for filename in sorted(os.listdir(REPORTS_DIR), reverse=True):
                if filename.startswith('report_') and (
                    filename.endswith('.pdf') or filename.endswith('.csv')
                ):
                    filepath = os.path.join(REPORTS_DIR, filename)
                    stat = os.stat(filepath)
                    reports.append({
                        'filename': filename,
                        'type': 'PDF' if filename.endswith('.pdf') else 'CSV',
                        'size': stat.st_size,
                        'size_formatted': self._format_bytes(stat.st_size),
                        'modified': datetime.fromtimestamp(
                            stat.st_mtime
                        ).isoformat(),
                        'path': filepath
                    })
        except Exception as e:
            logger.error('Failed to list reports: %s', str(e))

        return reports
