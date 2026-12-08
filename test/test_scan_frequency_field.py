"""Scan profile form interval conversion must preserve minute-backed storage."""

import unittest

from werkzeug.datastructures import MultiDict
from wtforms import Form

from app.models import ScanProfiles
from app.views import ScanFrequencyField, ScanprofilesView


class FrequencyForm(Form):
    """Use the same field and WTForms processing path as the profile GUI."""

    scan_cycle_minutes = ScanFrequencyField(default=720)


class ScanFrequencyFieldTest(unittest.TestCase):
    """Cover displayed values, accepted suffixes and invalid submissions."""

    def test_add_and_edit_forms_use_minute_backed_field(self):
        self.assertIs(
            ScanprofilesView.add_form_extra_fields["scan_cycle_minutes"].field_class,
            ScanFrequencyField,
        )
        self.assertIs(
            ScanprofilesView.edit_form_extra_fields["scan_cycle_minutes"].field_class,
            ScanFrequencyField,
        )

    def test_submitted_minutes_and_days_populate_integer_model_field(self):
        for submitted, minutes in (("90", 90), ("15d", 21600), (" 2D ", 2880)):
            with self.subTest(submitted=submitted):
                form = FrequencyForm(MultiDict({"scan_cycle_minutes": submitted}))
                self.assertTrue(form.validate(), form.errors)
                profile = ScanProfiles()
                form.populate_obj(profile)
                self.assertEqual(profile.scan_cycle_minutes, minutes)
                self.assertIsInstance(profile.scan_cycle_minutes, int)

    def test_edit_prefills_whole_days_without_rounding_other_intervals(self):
        for minutes, displayed in ((720, "720"), (1440, "1d"), (21600, "15d"), (1500, "1500")):
            with self.subTest(minutes=minutes):
                form = FrequencyForm(obj=ScanProfiles(scan_cycle_minutes=minutes))
                self.assertEqual(form.scan_cycle_minutes.data, displayed)

    def test_invalid_frequency_rejected(self):
        for submitted in ("", "0", "-1", "1.5d", "2h", "1dd", "١d"):
            with self.subTest(submitted=submitted):
                form = FrequencyForm(MultiDict({"scan_cycle_minutes": submitted}))
                self.assertFalse(form.validate())
                self.assertIn("scan_cycle_minutes", form.errors)


if __name__ == "__main__":
    unittest.main()
