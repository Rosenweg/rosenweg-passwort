// SPDX-License-Identifier: GPL-3.0-or-later
import 'dart:typed_data';

import 'package:pdf/pdf.dart';
import 'package:pdf/widgets.dart' as pw;

import '../werkzeuge.dart';

/// Blatt zum Ausdrucken mit dem Wiederherstellungscode.
Future<Uint8List> codeBlatt({required String code, required String name, required DateTime datum}) {
  final doc = pw.Document(title: 'Rosenweg Passwort – Wiederherstellungscode', author: 'Rosenweg Passwort');
  doc.addPage(pw.Page(
    pageFormat: PdfPageFormat.a4,
    margin: const pw.EdgeInsets.all(56),
    build: (c) => pw.Column(crossAxisAlignment: pw.CrossAxisAlignment.start, children: [
      pw.Text('Rosenweg Passwort', style: pw.TextStyle(fontSize: 26, fontWeight: pw.FontWeight.bold, color: PdfColor.fromInt(0xFFD62828))),
      pw.SizedBox(height: 4),
      pw.Text('Wiederherstellungscode', style: const pw.TextStyle(fontSize: 18)),
      pw.SizedBox(height: 24),
      pw.Text('Für: $name'),
      pw.Text('Erstellt: ${datumZeit(datum)}'),
      pw.SizedBox(height: 28),
      pw.Container(
        padding: const pw.EdgeInsets.symmetric(vertical: 20, horizontal: 16),
        decoration: pw.BoxDecoration(border: pw.Border.all(width: 2), borderRadius: pw.BorderRadius.circular(8)),
        child: pw.Center(child: pw.Text(code, style: pw.TextStyle(font: pw.Font.courierBold(), fontSize: 22, letterSpacing: 1))),
      ),
      pw.SizedBox(height: 28),
      pw.Text('Wozu?', style: pw.TextStyle(fontWeight: pw.FontWeight.bold)),
      pw.Bullet(text: 'Mit diesem Code kommen Sie wieder an Ihre Passwörter, wenn alle Ihre Geräte und Passkeys weg sind.'),
      pw.Bullet(text: 'Merken müssen Sie ihn nicht. Bewahren Sie dieses Blatt sicher auf, z. B. bei wichtigen Dokumenten.'),
      pw.Bullet(text: 'Wer den Code und Ihr Rosenweg-Konto hat, kann Ihre Passwörter lesen. Geben Sie ihn niemandem.'),
      pw.Bullet(text: 'Niemand im Rosenweg kann den Code wiederherstellen – auch die Technik nicht.'),
      pw.Bullet(text: 'Wenn Sie einen neuen Code erstellen, gilt dieser hier nicht mehr.'),
    ]),
  ));
  return doc.save();
}
