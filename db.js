const { Pool } = require('pg');
require('dotenv').config();

const pool = new Pool({
  host:     process.env.DB_HOST     || 'localhost',
  port:     process.env.DB_PORT     || 5432,
  database: process.env.DB_NAME     || 'fitlife',
  user:     process.env.DB_USER     || 'postgres',
  password: process.env.DB_PASSWORD || 'postgres',
});

pool.connect()
  .then(client => {
    console.log('PostgreSQL подключён успешно');
    client.release();
  })
  .catch(err => console.error('Ошибка подключения к PostgreSQL:', err.message));

module.exports = pool;
