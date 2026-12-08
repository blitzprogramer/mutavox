---
name: "Feature request / Propozycja funkcji"
about: An idea for the rack / Pomysł na rack
title: ""
labels: enhancement
body:
  - type: textarea
    id: problem
    attributes:
      label: What would it do? / Co miałoby robić?
      description: The voice or workflow you are missing. Brakujący Ci głos lub przepływ.
      placeholder: "I want to sound like... / Chcę brzmieć jak..."
    validations:
      required: true
  - type: textarea
    id: solution
    attributes:
      label: How would it fit the rack? / Jak to widzisz na panelu?
      description: A knob, a preset, a whole module? Pokrętło, preset, cały moduł?
    validations:
      required: true
