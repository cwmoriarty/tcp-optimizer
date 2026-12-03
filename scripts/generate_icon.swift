#!/usr/bin/env swift
import AppKit

guard CommandLine.arguments.count > 1 else {
    fputs("Usage: generate_icon.swift <output.iconset>\n", stderr)
    exit(1)
}

let iconsetPath = CommandLine.arguments[1]
let fm = FileManager.default
try fm.createDirectory(atPath: iconsetPath, withIntermediateDirectories: true)

func renderIconPNG(pixelSize: Int, to filePath: String) throws {
    guard let rep = NSBitmapImageRep(
        bitmapDataPlanes: nil,
        pixelsWide: pixelSize,
        pixelsHigh: pixelSize,
        bitsPerSample: 8,
        samplesPerPixel: 4,
        hasAlpha: true,
        isPlanar: false,
        colorSpaceName: .deviceRGB,
        bytesPerRow: 0,
        bitsPerPixel: 0
    ) else {
        throw NSError(domain: "IconGen", code: 1)
    }
    rep.size = NSSize(width: pixelSize, height: pixelSize)

    NSGraphicsContext.saveGraphicsState()
    guard let ctx = NSGraphicsContext(bitmapImageRep: rep) else {
        NSGraphicsContext.restoreGraphicsState()
        throw NSError(domain: "IconGen", code: 2)
    }
    NSGraphicsContext.current = ctx
    let cg = ctx.cgContext
    let s = CGFloat(pixelSize)

    // macOS squircle inset (~9.4% margin matches standard macOS icon grid)
    let pad = s * 0.094
    let rect = CGRect(x: pad, y: pad, width: s - pad * 2, height: s - pad * 2)
    let corner = rect.width * 0.225
    let bgPath = CGPath(roundedRect: rect, cornerWidth: corner, cornerHeight: corner, transform: nil)

    cg.saveGState()
    cg.addPath(bgPath)
    cg.clip()

    // Deep graphite-pine vertical gradient background
    let colorSpace = CGColorSpaceCreateDeviceRGB()
    let gradColors = [
        CGColor(red: 0.10, green: 0.14, blue: 0.12, alpha: 1.0),
        CGColor(red: 0.06, green: 0.08, blue: 0.07, alpha: 1.0),
    ] as CFArray
    if let grad = CGGradient(colorsSpace: colorSpace, colors: gradColors, locations: [0.0, 1.0]) {
        cg.drawLinearGradient(
            grad,
            start: CGPoint(x: s * 0.5, y: rect.maxY),
            end: CGPoint(x: s * 0.5, y: rect.minY),
            options: []
        )
    }

    // Subtle horizontal telemetry guide lines
    cg.setStrokeColor(CGColor(red: 0.455, green: 0.776, blue: 0.616, alpha: 0.14))
    cg.setLineWidth(max(1.0, s * 0.008))
    for frac in [0.33, 0.50, 0.67] as [CGFloat] {
        let y = rect.minY + rect.height * frac
        cg.move(to: CGPoint(x: rect.minX + rect.width * 0.12, y: y))
        cg.addLine(to: CGPoint(x: rect.maxX - rect.width * 0.12, y: y))
        cg.strokePath()
    }

    // Primary milkweed.app green (#74c69d) network pulse waveform
    let wave = CGMutablePath()
    let x0 = rect.minX + rect.width * 0.16
    let w = rect.width * 0.68
    let midY = rect.midY
    let amp = rect.height * 0.26

    wave.move(to: CGPoint(x: x0, y: midY))
    wave.addLine(to: CGPoint(x: x0 + w * 0.22, y: midY))
    wave.addLine(to: CGPoint(x: x0 + w * 0.36, y: midY + amp * 0.85))
    wave.addLine(to: CGPoint(x: x0 + w * 0.54, y: midY - amp * 0.95))
    wave.addLine(to: CGPoint(x: x0 + w * 0.68, y: midY + amp * 0.42))
    wave.addLine(to: CGPoint(x: x0 + w * 0.78, y: midY))
    wave.addLine(to: CGPoint(x: x0 + w, y: midY))

    cg.setStrokeColor(CGColor(red: 0.455, green: 0.776, blue: 0.616, alpha: 1.0))
    cg.setLineWidth(max(1.5, s * 0.058))
    cg.setLineCap(.round)
    cg.setLineJoin(.round)
    cg.addPath(wave)
    cg.strokePath()

    cg.restoreGState()

    // Crisp outer border
    cg.addPath(bgPath)
    cg.setStrokeColor(CGColor(red: 0.455, green: 0.776, blue: 0.616, alpha: 0.28))
    cg.setLineWidth(max(1.0, s * 0.015))
    cg.strokePath()

    NSGraphicsContext.restoreGraphicsState()

    guard let png = rep.representation(using: .png, properties: [:]) else {
        throw NSError(domain: "IconGen", code: 3)
    }
    try png.write(to: URL(fileURLWithPath: filePath))
}

let specs: [(String, Int)] = [
    ("icon_16x16.png", 16),
    ("icon_16x16@2x.png", 32),
    ("icon_32x32.png", 32),
    ("icon_32x32@2x.png", 64),
    ("icon_128x128.png", 128),
    ("icon_128x128@2x.png", 256),
    ("icon_256x256.png", 256),
    ("icon_256x256@2x.png", 512),
    ("icon_512x512.png", 512),
    ("icon_512x512@2x.png", 1024),
]

for (name, px) in specs {
    try renderIconPNG(pixelSize: px, to: "\(iconsetPath)/\(name)")
}
