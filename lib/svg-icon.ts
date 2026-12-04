const icons = new Map<string, SVGSVGElement>();

export function svgIcon(source: string): SVGSVGElement {
	let icon = icons.get(source);
	if (!icon) {
		const parsed = new DOMParser().parseFromString(source, 'image/svg+xml');
		const root = parsed.documentElement;
		if (!(root instanceof SVGSVGElement) || root.namespaceURI !== 'http://www.w3.org/2000/svg') {
			throw new Error('Invalid bundled SVG icon.');
		}
		icon = root;
		icons.set(source, icon);
	}
	return document.importNode(icon, true);
}
