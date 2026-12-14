const bcrypt = require('bcryptjs');
const { queryOne, runSql } = require('./db');

function seedDatabase() {
  const adminEmail = (process.env.ADMIN_EMAIL || 'selvamanikumaran@gmail.com').trim().toLowerCase();
  const adminPassword = process.env.ADMIN_PASSWORD || 'sendhudharani139';

  // 1. Ensure Admin Account Exists
  const existingAdmin = queryOne('SELECT id FROM users WHERE email = ?', [adminEmail]);
  if (!existingAdmin) {
    const hash = bcrypt.hashSync(adminPassword, 10);
    runSql(
      'INSERT INTO users (name, email, password_hash, role, department) VALUES (?, ?, ?, ?, ?)',
      ['SMK Campus Admin', adminEmail, hash, 'admin', 'Administration']
    );
  }

  // 2. Permanent Campus Buildings, Rooms & Technicians (Edit these for your college)
  const buildingCount = queryOne('SELECT COUNT(*) AS count FROM buildings');
  if (buildingCount && buildingCount.count === 0) {
    const blocks = [
      {
        code: 'MAIN',
        name: 'Main Academic Block',
        rooms: [
          { room_no: 'M-101', room_name: 'Lecture Hall 1', floor: 'Ground' },
          { room_no: 'M-102', room_name: 'Principal & Admin Office', floor: 'Ground' },
          { room_no: 'M-201', room_name: 'Smart Seminar Hall', floor: '1st Floor' }
        ]
      },
      {
        code: 'CSE',
        name: 'Computer Science & IT Block',
        rooms: [
          { room_no: 'CS-101', room_name: 'Programming Lab I', floor: 'Ground' },
          { room_no: 'CS-102', room_name: 'AI & Data Science Lab', floor: 'Ground' },
          { room_no: 'CS-201', room_name: 'Final Year Project Lab', floor: '1st Floor' }
        ]
      },
      {
        code: 'ECE',
        name: 'Electronics & Electrical Block',
        rooms: [
          { room_no: 'EC-101', room_name: 'Microprocessor & VLSI Lab', floor: 'Ground' },
          { room_no: 'EE-104', room_name: 'Electrical Machines Lab', floor: 'Ground' }
        ]
      },
      {
        code: 'LIB',
        name: 'Central Library & Hostel Block',
        rooms: [
          { room_no: 'L-01', room_name: 'Digital Library & Reading Hall', floor: 'Ground' },
          { room_no: 'H-101', room_name: 'Boys Hostel Common Room', floor: 'Ground' },
          { room_no: 'H-201', room_name: 'Girls Hostel Study Hall', floor: '1st Floor' }
        ]
      }
    ];

    for (const b of blocks) {
      const bId = runSql('INSERT INTO buildings (code, name) VALUES (?, ?)', [b.code, b.name]);
      for (const r of b.rooms) {
        runSql(
          'INSERT INTO rooms (building_id, room_no, room_name, floor) VALUES (?, ?, ?, ?)',
          [bId, r.room_no, r.room_name, r.floor]
        );
      }
    }
  }

  const techCount = queryOne('SELECT COUNT(*) AS count FROM technicians');
  if (techCount && techCount.count === 0) {
    const defaultTechs = [
      { name: 'Karthik Rajan', specialty: 'Electrical', phone: '98401 11223' },
      { name: 'Murugan S', specialty: 'Plumbing', phone: '98402 44556' },
      { name: 'Praveen Kumar', specialty: 'IT / Network', phone: '98403 77889' },
      { name: 'Senthil Nathan', specialty: 'Carpentry / Furniture', phone: '98404 99001' },
      { name: 'Vignesh M', specialty: 'AC / Cooling', phone: '98405 22334' }
    ];

    for (const t of defaultTechs) {
      runSql(
        'INSERT INTO technicians (name, specialty, phone, active) VALUES (?, ?, ?, 1)',
        [t.name, t.specialty, t.phone]
      );
    }
  }
}

module.exports = { seedDatabase };
