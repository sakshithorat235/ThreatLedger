// In-process event bus. The SSE endpoint relays these to connected browsers
// so dashboards update live as blocks arrive from the network.

const { EventEmitter } = require('events');

const events = new EventEmitter();
events.setMaxListeners(200);

module.exports = events;
