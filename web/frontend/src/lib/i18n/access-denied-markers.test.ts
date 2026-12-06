// Arenet - Homelab-friendly reverse proxy with integrated security
// Copyright (C) 2026  The Arenet Authors
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License as
// published by the Free Software Foundation, either version 3 of the
// License, or (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU Affero General Public License for more details.
//
// You should have received a copy of the GNU Affero General Public License
// along with this program.  If not, see https://www.gnu.org/licenses/.

import { describe, it, expect } from 'vitest';
import en from './locales/en.json';
import fr from './locales/fr.json';

// G_contact_markers_documented (#362 D11): both locales' Access Denied
// editor note must document the literal contact-block marker convention,
// so an operator writing a custom template knows how the conditional
// "contact us" block is toggled. Without this, the markers are an
// undocumented magic string — the class the guard skill §5 warns about.
describe('#362 access-denied contact markers are documented', () => {
	for (const [name, locale] of [
		['en', en],
		['fr', fr]
	] as const) {
		it(`${name} markersNote mentions the literal markers`, () => {
			const note = locale.errorPages?.accessDenied?.markersNote ?? '';
			expect(note).toContain('<!--arenet:contact-->');
			expect(note).toContain('<!--/arenet:contact-->');
		});
		it(`${name} has an Access Denied tab label`, () => {
			expect(locale.errorPages?.accessDenied?.tabLabel ?? '').not.toBe('');
		});
	}
});
