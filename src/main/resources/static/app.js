// Small progressive enhancements for every page. Everything works without it, just with fewer comforts.
// Loaded as a file because the CSP forbids inline scripts.
'use strict';
(function () {
  // Confirmation before destructive actions: <form data-confirm="Delete this domain?">
  document.addEventListener('submit', function (event) {
    const form = event.target;
    if (form.dataset && form.dataset.confirm && !window.confirm(form.dataset.confirm)) event.preventDefault();
  });

  // Copy buttons: <button data-copy="id-of-element">
  document.querySelectorAll('[data-copy]').forEach(function (button) {
    button.addEventListener('click', function () {
      const source = document.getElementById(button.dataset.copy);
      if (!source || !navigator.clipboard) return;
      navigator.clipboard.writeText(source.textContent).then(function () {
        // Only the text: a button with an icon keeps it in its own span
        const target = button.querySelector('.label') || button;
        const label = target.textContent;
        target.textContent = button.dataset.copied || 'Copied';
        setTimeout(function () { target.textContent = label; }, 1500);
      });
    });
  });

  // Command templates filled from inputs: <pre id="x" data-template="... {domain} ... {port}"> and
  // <input data-fills="x" data-key="domain" data-allowed="a-z0-9.,-">. Characters outside data-allowed are dropped,
  // so a field can never add a second shell argument.
  document.querySelectorAll('input[data-fills]').forEach(function (input) {
    input.addEventListener('input', function () {
      const target = document.getElementById(input.dataset.fills);
      if (!target || !target.dataset.template) return;
      let text = target.dataset.template;
      document.querySelectorAll('input[data-fills="' + input.dataset.fills + '"]').forEach(function (field) {
        const allowed = new RegExp('[^' + (field.dataset.allowed || 'a-z0-9') + ']', 'g');
        const value = field.value.toLowerCase().replace(allowed, '') || field.placeholder;
        text = text.split('{' + field.dataset.key + '}').join(value);
      });
      target.textContent = text;
    });
  });

  // Country pickers: a filter for the checkbox list and a summary of the picked countries
  document.querySelectorAll('[data-country-picker]').forEach(function (picker) {
    const summary = picker.querySelector('summary');
    const boxes = Array.prototype.slice.call(picker.querySelectorAll('input[type=checkbox]'));
    const filter = picker.querySelector('input[type=search]');
    function update() {
      const codes = boxes.filter(function (box) { return box.checked; }).map(function (box) { return box.value; });
      summary.textContent = codes.length ? (picker.dataset.selected || '{0} selected: {1}').replace('{0}', codes.length).replace('{1}', codes.join(', ')) : (picker.dataset.none || 'None selected');
    }
    boxes.forEach(function (box) { box.addEventListener('change', update); });
    filter.addEventListener('input', function () {
      const query = filter.value.trim().toLowerCase();
      boxes.forEach(function (box) { box.parentElement.hidden = query !== '' && box.parentElement.textContent.toLowerCase().indexOf(query) < 0; });
    });
    // Enter in the filter must not save the whole profile
    filter.addEventListener('keydown', function (event) { if (event.key === 'Enter') event.preventDefault(); });
  });

  // Help texts: keep them inside the window. They open to the right of the question mark, a text that would run past the
  // right or left edge is moved back.
  document.querySelectorAll('.help').forEach(function (help) {
    const pop = help.querySelector('.help-pop');
    if (!pop) return;
    function place() {
      requestAnimationFrame(function () {
        pop.style.left = '';
        const rect = pop.getBoundingClientRect();
        const margin = 12;
        const width = document.documentElement.clientWidth;
        if (rect.right > width - margin) pop.style.left = (-8 - (rect.right - (width - margin))) + 'px';
        else if (rect.left < margin) pop.style.left = (-8 + (margin - rect.left)) + 'px';
      });
    }
    help.addEventListener('mouseenter', place);
    help.addEventListener('focusin', place);
  });

  // List editors over a text area (<textarea data-list="entries|headers|header-rules">). The text area stays the form
  // field: it is hidden and gets the lines back on every change, so the server reads the same text as without
  // JavaScript. A text that does not parse keeps the plain text area, nothing typed is lost.
  document.querySelectorAll('textarea[data-list]').forEach(function (area) {
    const mode = area.dataset.list;
    const text = function (key, fallback) { return area.dataset[key] || fallback; };
    const lines = area.value.split('\n').map(function (line) { return line.trim(); }).filter(function (line) { return line !== ''; });
    const actions = ['set', 'add', 'remove'];
    function parse(line) {
      if (mode === 'entries') return { value: line };
      let action = null;
      let rest = line;
      if (mode === 'header-rules') {
        action = line.split(/\s+/)[0].toLowerCase();
        if (actions.indexOf(action) < 0) return null;
        rest = line.substring(line.indexOf(' ') + 1).trim();
        if (action === 'remove') return { action: action, name: rest, value: '' };
      }
      const colon = rest.indexOf(':');
      if (colon <= 0) return null;
      return { action: action, name: rest.substring(0, colon).trim(), value: rest.substring(colon + 1).trim() };
    }
    const items = lines.map(parse);
    if (items.some(function (item) { return item === null; })) return;

    const box = document.createElement('div');
    box.className = 'list-editor';
    const list = document.createElement('div');
    list.className = mode === 'entries' ? 'chips' : 'kv-rows';
    box.appendChild(list);

    function write() {
      area.value = Array.prototype.map.call(list.children, function (row) {
        if (mode === 'entries') return row.dataset.value;
        const name = row.querySelector('.kv-name').value.trim();
        if (name === '') return '';
        const action = row.querySelector('select') ? row.querySelector('select').value : null;
        const value = row.querySelector('.kv-value').value.trim();
        if (action === 'remove') return 'remove ' + name;
        return (action ? action + ' ' : '') + name + ': ' + value;
      }).filter(function (line) { return line !== ''; }).join('\n');
    }
    function removeButton(row) {
      const button = document.createElement('button');
      button.type = 'button';
      button.className = 'chip-remove';
      button.textContent = '×';
      button.setAttribute('aria-label', text('remove', 'Remove'));
      button.addEventListener('click', function () { row.remove(); write(); });
      return button;
    }
    function addChip(value) {
      value = value.trim();
      if (value === '') return;
      const exists = Array.prototype.some.call(list.children, function (chip) { return chip.dataset.value === value; });
      if (exists) return;
      const chip = document.createElement('span');
      chip.className = 'chip';
      chip.dataset.value = value;
      const label = document.createElement('span');
      label.textContent = value;
      chip.appendChild(label);
      chip.appendChild(removeButton(chip));
      list.appendChild(chip);
    }
    function addRow(item) {
      const row = document.createElement('div');
      row.className = 'kv-row';
      let select = null;
      if (mode === 'header-rules') {
        select = document.createElement('select');
        actions.forEach(function (action) {
          const option = document.createElement('option');
          option.value = action;
          option.textContent = action;
          select.appendChild(option);
        });
        select.value = item.action || 'set';
        row.appendChild(select);
      }
      const name = document.createElement('input');
      name.type = 'text';
      name.className = 'kv-name';
      name.placeholder = text('name', 'Name');
      name.setAttribute('aria-label', text('name', 'Name'));
      name.value = item.name || '';
      const value = document.createElement('input');
      value.type = 'text';
      value.className = 'kv-value';
      value.placeholder = text('value', 'Value');
      value.setAttribute('aria-label', text('value', 'Value'));
      value.value = item.value || '';
      [name, value].forEach(function (input) {
        input.setAttribute('autocomplete', 'off');
        input.setAttribute('spellcheck', 'false');
        input.addEventListener('input', write);
        // Enter must not save the whole form from a row
        input.addEventListener('keydown', function (event) { if (event.key === 'Enter') event.preventDefault(); });
      });
      function showValue() { value.hidden = select !== null && select.value === 'remove'; }
      if (select) select.addEventListener('change', function () { showValue(); write(); });
      showValue();
      row.appendChild(name);
      row.appendChild(value);
      row.appendChild(removeButton(row));
      list.appendChild(row);
      return name;
    }

    const add = document.createElement('div');
    add.className = 'list-add';
    const button = document.createElement('button');
    button.type = 'button';
    button.className = 'btn sm';
    button.textContent = text('add', 'Add');
    if (mode === 'entries') {
      items.forEach(function (item) { addChip(item.value); });
      const input = document.createElement('input');
      input.type = 'text';
      input.placeholder = text('entry', 'New entry');
      input.setAttribute('aria-label', area.getAttribute('aria-label') || '');
      input.setAttribute('autocomplete', 'off');
      input.setAttribute('spellcheck', 'false');
      function take() {
        addChip(input.value);
        input.value = '';
        write();
      }
      // A text field drops the line breaks of pasted text, a pasted list would become one glued entry. So a paste with
      // several lines adds one chip per line instead.
      input.addEventListener('paste', function (event) {
        const pasted = event.clipboardData ? event.clipboardData.getData('text') : '';
        if (pasted.indexOf('\n') < 0) return;
        event.preventDefault();
        pasted.split(/\r?\n/).forEach(addChip);
        write();
      });
      input.addEventListener('keydown', function (event) {
        if (event.key !== 'Enter') return;
        event.preventDefault();
        take();
      });
      button.addEventListener('click', function () { take(); input.focus(); });
      // Typed but not added yet still counts when the form is saved
      if (area.form) area.form.addEventListener('submit', take);
      add.appendChild(input);
    } else {
      items.forEach(addRow);
      button.addEventListener('click', function () { addRow({}).focus(); });
    }
    add.appendChild(button);
    box.appendChild(add);

    area.required = false;
    area.hidden = true;
    area.parentNode.insertBefore(box, area.nextSibling);
  });

  // Selects and switches that submit their form on change: <select data-autosubmit>, <input data-autosubmit>
  document.querySelectorAll('select[data-autosubmit], input[data-autosubmit]').forEach(function (field) {
    field.addEventListener('change', function () { if (field.form) field.form.requestSubmit(); });
  });
})();
